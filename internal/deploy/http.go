package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// Handler serves the deployment REST API (see docs/deployments.md).
//
// Role rules: viewers read; operators start and cancel deployments (and
// with a group-scoped operator role, only when every target server is in
// one of their groups); admins manage plans, schedules and validation
// scripts, since scripts execute on servers (architecture §7.4).
type Handler struct {
	Repo      Repo
	Orch      *Orchestrator
	Inventory Inventory
	Audit     Auditor // optional
	// JobProgress, when set, lets GET /deployments/{id} show each server's
	// live job progress. It returns nil for a job without progress.
	JobProgress func(ctx context.Context, jobID int64) (*model.JobProgress, error)
	Now         func() time.Time
	Log         *slog.Logger
}

// Routes registers every endpoint on mux. The session middleware must have
// run before (auth.Require reads the principal from the context).
func (h *Handler) Routes(mux *http.ServeMux) {
	const p = "/api/v1"
	viewer := func(f http.HandlerFunc) http.Handler { return auth.RequireAny(model.RoleViewer, f) }
	operator := func(f http.HandlerFunc) http.Handler { return auth.RequireAny(model.RoleOperator, f) }
	admin := func(f http.HandlerFunc) http.Handler { return auth.Require(model.RoleAdmin, f) }

	mux.Handle("GET "+p+"/deployment-plans", viewer(h.listPlans))
	mux.Handle("POST "+p+"/deployment-plans", admin(h.createPlan))
	mux.Handle("GET "+p+"/deployment-plans/{id}", viewer(h.getPlan))
	mux.Handle("PATCH "+p+"/deployment-plans/{id}", admin(h.updatePlan))
	mux.Handle("DELETE "+p+"/deployment-plans/{id}", admin(h.deletePlan))

	mux.Handle("POST "+p+"/deployment-plans/{id}/preflight", operator(h.preflightPlan))

	mux.Handle("GET "+p+"/deployments", viewer(h.listDeployments))
	mux.Handle("POST "+p+"/deployments", operator(h.startDeployment))
	mux.Handle("GET "+p+"/deployments/{id}", viewer(h.getDeployment))
	mux.Handle("POST "+p+"/deployments/{id}/cancel", operator(h.cancelDeployment))

	mux.Handle("GET "+p+"/schedules", viewer(h.listSchedules))
	mux.Handle("POST "+p+"/schedules", admin(h.createSchedule))
	mux.Handle("GET "+p+"/schedules/{id}", viewer(h.getSchedule))
	mux.Handle("PATCH "+p+"/schedules/{id}", admin(h.updateSchedule))
	mux.Handle("DELETE "+p+"/schedules/{id}", admin(h.deleteSchedule))

	mux.Handle("GET "+p+"/validation-scripts", viewer(h.listScripts))
	mux.Handle("POST "+p+"/validation-scripts", admin(h.createScript))
	mux.Handle("GET "+p+"/validation-scripts/{id}", viewer(h.getScript))
	mux.Handle("PUT "+p+"/validation-scripts/{id}", admin(h.updateScript))
	mux.Handle("DELETE "+p+"/validation-scripts/{id}", admin(h.deleteScript))
	mux.Handle("POST "+p+"/validation-scripts/{id}/copy", admin(h.copyScript))
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func items[T any](xs []T) map[string]any { return map[string]any{"items": xs} }

type badRequest string

func (b badRequest) Error() string { return string(b) }

func (h *Handler) fail(w http.ResponseWriter, err error) {
	var br badRequest
	switch {
	case errors.As(err, &br):
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, ErrNotFound):
		auth.WriteError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrConflict), errors.Is(err, ErrCycle):
		auth.WriteError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, ErrNoTargets):
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
	default:
		if h.Log != nil {
			h.Log.Error("deploy api", "err", err)
		}
		auth.WriteError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, badRequest("invalid id")
	}
	return id, nil
}

// decode reads a JSON body into v (which may already hold the current
// object: PATCH works by decoding the request on top of it, so absent
// fields keep their values).
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("invalid JSON body: " + err.Error())
	}
	return nil
}

func actor(r *http.Request) string {
	if p, ok := auth.FromContext(r.Context()); ok {
		return p.Username
	}
	return ""
}

func (h *Handler) audit(r *http.Request, action, target string, details any) {
	if h.Audit == nil {
		return
	}
	raw, _ := json.Marshal(details)
	_ = h.Audit.Audit(r.Context(), model.AuditEntry{At: h.now(), Actor: actor(r), Action: action, Target: target, Details: raw})
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// --- plans ---

func (h *Handler) listPlans(w http.ResponseWriter, r *http.Request) {
	ps, err := h.Repo.ListPlans(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items(ps))
}

func (h *Handler) getPlan(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		var p DeploymentPlan
		if p, err = h.Repo.GetPlan(r.Context(), id); err == nil {
			writeJSON(w, http.StatusOK, p)
			return
		}
	}
	h.fail(w, err)
}

// checkPlan validates a plan and, when possible, plans its waves now so a
// dependency cycle is reported when the plan is saved, not at 2 a.m.
func (h *Handler) checkPlan(r *http.Request, p *DeploymentPlan) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return badRequest("name is required")
	}
	if p.Reboot == "" {
		p.Reboot = RebootIfRequired
	}
	if !p.Reboot.Valid() {
		return badRequest("reboot must be never, if_required or always")
	}
	if p.MaxParallel < 0 || p.MaxFailures < 0 || p.HealthCheckTimeoutSec < 0 {
		return badRequest("max_parallel, max_failures and health_check_timeout_sec must be >= 0")
	}
	if p.RebootWindow != nil {
		if err := p.RebootWindow.Validate(); err != nil {
			return badRequest("reboot_window: " + err.Error())
		}
	}
	if p.SnapshotMode != "" && !p.SnapshotMode.Valid() {
		return badRequest("snapshot_mode must be default, all or skip")
	}
	p.SnapshotMode = p.EffectiveSnapshotMode()
	p.Snapshot = p.SnapshotMode != SnapshotSkip
	if p.RevertOnFailure && !p.Snapshot {
		return badRequest("revert_on_failure requires snapshot")
	}
	for _, c := range p.Checks {
		switch c.Kind {
		case CheckHostReachable:
		case CheckServiceRunning:
			if !validServiceName(c.Arg) {
				return badRequest("service_running needs a valid service name")
			}
		case CheckTCPPort:
			if n, err := strconv.Atoi(c.Arg); err != nil || n < 1 || n > 65535 {
				return badRequest("tcp_port needs a port number")
			}
		case CheckHTTP200:
			if !strings.HasPrefix(c.Arg, "http://") && !strings.HasPrefix(c.Arg, "https://") {
				return badRequest("http_200 needs an http(s) URL")
			}
		default:
			return badRequest(fmt.Sprintf("unknown check %q", c.Kind))
		}
	}
	for _, v := range append(append([]ValidationRef{}, p.Captures...), p.Validations...) {
		if _, err := h.Repo.GetScript(r.Context(), v.ScriptID, v.Version); err != nil {
			return badRequest(fmt.Sprintf("validation script %d version %d not found", v.ScriptID, v.Version))
		}
	}
	if h.Orch != nil && h.Inventory != nil {
		targets, err := h.Orch.ResolveTargets(r.Context(), *p)
		if err != nil {
			return badRequest(err.Error())
		}
		deps, _, err := rebootGraph(r.Context(), h.Inventory)
		if err != nil {
			return err
		}
		if _, err := PlanWaves(targets, deps, p.MaxParallel); err != nil {
			return err
		}
	}
	return nil
}

func (h *Handler) createPlan(w http.ResponseWriter, r *http.Request) {
	var p DeploymentPlan
	if err := decode(r, &p); err != nil {
		h.fail(w, err)
		return
	}
	if err := h.checkPlan(r, &p); err != nil {
		h.fail(w, err)
		return
	}
	p, err := h.Repo.CreatePlan(r.Context(), p)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "deployment_plan.create", fmt.Sprintf("deployment_plan:%d", p.ID), p)
	writeJSON(w, http.StatusCreated, p)
}

func (h *Handler) updatePlan(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	p, err := h.Repo.GetPlan(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if err := decode(r, &p); err != nil {
		h.fail(w, err)
		return
	}
	p.ID = id
	if err := h.checkPlan(r, &p); err != nil {
		h.fail(w, err)
		return
	}
	if p, err = h.Repo.UpdatePlan(r.Context(), p); err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "deployment_plan.update", fmt.Sprintf("deployment_plan:%d", id), p)
	writeJSON(w, http.StatusOK, p)
}

func (h *Handler) deletePlan(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		err = h.Repo.DeletePlan(r.Context(), id)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "deployment_plan.delete", fmt.Sprintf("deployment_plan:%d", id), nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- deployments ---

func (h *Handler) listDeployments(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	ds, err := h.Repo.ListDeployments(r.Context(), limit)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items(ds))
}

func (h *Handler) getDeployment(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		var d Deployment
		if d, err = h.Repo.GetDeployment(r.Context(), id); err == nil {
			h.addProgress(r.Context(), &d)
			writeJSON(w, http.StatusOK, d)
			return
		}
	}
	h.fail(w, err)
}

// addProgress attaches the live progress of the job behind each running
// stage. A lookup failure only leaves that row without progress.
func (h *Handler) addProgress(ctx context.Context, d *Deployment) {
	if h.JobProgress == nil || d.Status.Terminal() {
		return
	}
	for i := range d.Servers {
		s := &d.Servers[i]
		var job *int64
		switch s.Stage {
		case StageInstall:
			job = s.InstallJobID
		case StageReboot:
			job = s.RebootJobID
		}
		if job == nil {
			continue
		}
		if p, err := h.JobProgress(ctx, *job); err == nil {
			s.Progress = p
		}
	}
}

// mayOperate reports whether the caller holds operator on every server.
// A global operator always may; a group-scoped one only if each server
// is in one of their groups.
func (h *Handler) mayOperate(r *http.Request, serverIDs []int64) (bool, error) {
	p, _ := auth.FromContext(r.Context())
	if p.Has(model.RoleOperator) {
		return true, nil
	}
	for _, id := range serverIDs {
		s, err := h.Inventory.GetServer(r.Context(), id)
		if err != nil {
			return false, err
		}
		if !p.CanOnServer(model.RoleOperator, s.GroupIDs) {
			return false, nil
		}
	}
	return true, nil
}

// preflightPlan reports, per target server, whether a deployment of the plan
// would be blocked because its updates cannot be undone and no real snapshot
// protects it. It runs read-only checks on the servers, so it needs operator
// rights on every target, like starting the deployment.
func (h *Handler) preflightPlan(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	plan, err := h.Repo.GetPlan(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	targets, err := h.Orch.ResolveTargets(r.Context(), plan)
	if err != nil {
		h.fail(w, err)
		return
	}
	if ok, err := h.mayOperate(r, targets); err != nil || !ok {
		if err != nil {
			h.fail(w, err)
			return
		}
		auth.WriteError(w, http.StatusForbidden, "forbidden", "operator role required on every target server")
		return
	}
	writeJSON(w, http.StatusOK, items(h.Orch.PreflightPlan(r.Context(), plan, targets)))
}

func (h *Handler) startDeployment(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PlanID int64 `json:"plan_id"`
		// AcknowledgeUnprotected lists servers that may install without a
		// real snapshot although their updates cannot be undone (the
		// second confirmation step; see POST /deployment-plans/{id}/preflight).
		AcknowledgeUnprotected []int64 `json:"acknowledge_unprotected_server_ids"`
	}
	if err := decode(r, &body); err != nil {
		h.fail(w, err)
		return
	}
	if body.PlanID <= 0 {
		h.fail(w, badRequest("plan_id is required"))
		return
	}
	plan, err := h.Repo.GetPlan(r.Context(), body.PlanID)
	if err != nil {
		h.fail(w, err)
		return
	}
	targets, err := h.Orch.ResolveTargets(r.Context(), plan)
	if err != nil {
		h.fail(w, err)
		return
	}
	if ok, err := h.mayOperate(r, targets); err != nil || !ok {
		if err != nil {
			h.fail(w, err)
			return
		}
		auth.WriteError(w, http.StatusForbidden, "forbidden", "operator role required on every target server")
		return
	}
	for _, id := range body.AcknowledgeUnprotected {
		if !slices.Contains(targets, id) {
			h.fail(w, badRequest(fmt.Sprintf("acknowledge_unprotected_server_ids: server %d is not a target of this plan", id)))
			return
		}
	}
	d, err := h.Orch.StartAck(r.Context(), body.PlanID, actor(r), nil, body.AcknowledgeUnprotected)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "deployment.start", fmt.Sprintf("deployment:%d", d.ID), map[string]any{"plan_id": body.PlanID, "acknowledged_unprotected": body.AcknowledgeUnprotected})
	writeJSON(w, http.StatusAccepted, d)
}

func (h *Handler) cancelDeployment(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	d, err := h.Repo.GetDeployment(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	ids := make([]int64, len(d.Servers))
	for i, s := range d.Servers {
		ids[i] = s.ServerID
	}
	if ok, err := h.mayOperate(r, ids); err != nil || !ok {
		if err != nil {
			h.fail(w, err)
			return
		}
		auth.WriteError(w, http.StatusForbidden, "forbidden", "operator role required on every target server")
		return
	}
	if err := h.Orch.Cancel(r.Context(), id); err != nil {
		if errors.Is(err, ErrConflict) {
			err = fmt.Errorf("%w: deployment is already %s", ErrConflict, d.Status)
		}
		h.fail(w, err)
		return
	}
	h.audit(r, "deployment.cancel", fmt.Sprintf("deployment:%d", id), nil)
	d, err = h.Repo.GetDeployment(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// --- schedules ---

func (h *Handler) listSchedules(w http.ResponseWriter, r *http.Request) {
	ss, err := h.Repo.ListSchedules(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items(ss))
}

func (h *Handler) getSchedule(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		var s Schedule
		if s, err = h.Repo.GetSchedule(r.Context(), id); err == nil {
			writeJSON(w, http.StatusOK, s)
			return
		}
	}
	h.fail(w, err)
}

// prepareSchedule validates s and computes its next run, so the scheduler
// and the UI both see when it will fire.
func (h *Handler) prepareSchedule(r *http.Request, s *Schedule) error {
	if err := ValidateSchedule(*s); err != nil {
		return badRequest(err.Error())
	}
	if _, err := h.Repo.GetPlan(r.Context(), s.PlanID); err != nil {
		return badRequest("plan not found")
	}
	s.NextRunAt = nil
	if s.Enabled {
		next, err := NextRun(*s, h.now())
		if err != nil {
			return badRequest(err.Error())
		}
		s.NextRunAt = &next
	}
	return nil
}

// scheduleInput is the writable subset of Schedule. Using a separate type
// (instead of decoding into Schedule) keeps clients from setting
// next_run_at or last_deployment_id.
type scheduleInput struct {
	PlanID            *int64      `json:"plan_id"`
	Name              *string     `json:"name"`
	Cron              *string     `json:"cron"`
	TZ                *string     `json:"tz"`
	Enabled           *bool       `json:"enabled"`
	MaintenanceWindow *TimeWindow `json:"maintenance_window"`
	ClearWindow       bool        `json:"clear_maintenance_window"`
	TargetGroupIDs    []int64     `json:"target_group_ids"`
	TargetServerIDs   []int64     `json:"target_server_ids"`
}

func (in scheduleInput) apply(s *Schedule) {
	if in.PlanID != nil {
		s.PlanID = *in.PlanID
	}
	if in.Name != nil {
		s.Name = *in.Name
	}
	if in.Cron != nil {
		s.Cron = *in.Cron
	}
	if in.TZ != nil {
		s.TZ = *in.TZ
	}
	if in.Enabled != nil {
		s.Enabled = *in.Enabled
	}
	if in.MaintenanceWindow != nil {
		s.MaintenanceWindow = in.MaintenanceWindow
	}
	if in.ClearWindow {
		s.MaintenanceWindow = nil
	}
	if in.TargetGroupIDs != nil {
		s.TargetGroupIDs = in.TargetGroupIDs
	}
	if in.TargetServerIDs != nil {
		s.TargetServerIDs = in.TargetServerIDs
	}
}

func (h *Handler) createSchedule(w http.ResponseWriter, r *http.Request) {
	var in scheduleInput
	if err := decode(r, &in); err != nil {
		h.fail(w, err)
		return
	}
	s := Schedule{Enabled: true}
	in.apply(&s)
	if err := h.prepareSchedule(r, &s); err != nil {
		h.fail(w, err)
		return
	}
	s, err := h.Repo.CreateSchedule(r.Context(), s)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "schedule.create", fmt.Sprintf("schedule:%d", s.ID), s)
	writeJSON(w, http.StatusCreated, s)
}

func (h *Handler) updateSchedule(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	s, err := h.Repo.GetSchedule(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	var in scheduleInput
	if err := decode(r, &in); err != nil {
		h.fail(w, err)
		return
	}
	in.apply(&s)
	if err := h.prepareSchedule(r, &s); err != nil {
		h.fail(w, err)
		return
	}
	if s, err = h.Repo.UpdateSchedule(r.Context(), s); err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "schedule.update", fmt.Sprintf("schedule:%d", id), s)
	writeJSON(w, http.StatusOK, s)
}

func (h *Handler) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		err = h.Repo.DeleteSchedule(r.Context(), id)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "schedule.delete", fmt.Sprintf("schedule:%d", id), nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- validation scripts ---

func (h *Handler) listScripts(w http.ResponseWriter, r *http.Request) {
	ss, err := h.Repo.ListScripts(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, items(ss))
}

func (h *Handler) getScript(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	vs, err := h.Repo.ListScriptVersions(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	s := vs[0]
	s.Versions = vs
	writeJSON(w, http.StatusOK, s)
}

type scriptInput struct {
	Name        string      `json:"name"`
	OSFamily    string      `json:"os_family"`
	Shell       ScriptShell `json:"shell"`
	Script      string      `json:"script"`
	TimeoutSec  int         `json:"timeout_sec"`
	Role        string      `json:"role"`
	Description string      `json:"description"`
}

var errBuiltinReadOnly = fmt.Errorf("%w: built-in scripts are read-only; copy it to make your own", ErrConflict)

// refuseBuiltin returns errBuiltinReadOnly when script id is a built-in.
func (h *Handler) refuseBuiltin(ctx context.Context, id int64) error {
	s, err := h.Repo.GetScript(ctx, id, 0)
	if err != nil {
		return err
	}
	if s.Builtin {
		return errBuiltinReadOnly
	}
	return nil
}

// copyScript makes an editable script from the latest version of another
// (typically a built-in), keeping role, description and settings.
func (h *Handler) copyScript(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		h.fail(w, err)
		return
	}
	src, err := h.Repo.GetScript(r.Context(), id, 0)
	if err == nil && strings.TrimSpace(in.Name) == "" {
		err = badRequest("name is required")
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	src.Name, src.CreatedBy, src.BuiltinKey, src.Builtin = strings.TrimSpace(in.Name), actor(r), "", false
	out, err := h.Repo.CreateScript(r.Context(), src)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "validation_script.copy", fmt.Sprintf("validation_script:%d", out.ID), map[string]any{"from": id})
	writeJSON(w, http.StatusCreated, out)
}

func (in scriptInput) toScript(r *http.Request) (ValidationScript, error) {
	s := ValidationScript{Name: strings.TrimSpace(in.Name), OSFamily: in.OSFamily, Shell: in.Shell,
		Script: in.Script, TimeoutSec: in.TimeoutSec, CreatedBy: actor(r), Role: in.Role, Description: strings.TrimSpace(in.Description)}
	switch s.Role {
	case "", RoleDrain, RoleCapture, RoleValidation, RoleResume:
	default:
		return s, badRequest("role must be drain, capture, validation, resume or empty")
	}
	if s.Name == "" {
		return s, badRequest("name is required")
	}
	if s.Shell == "" {
		s.Shell = ShellPOSIX
		if s.OSFamily == "windows" {
			s.Shell = ShellPowerShell
		}
	}
	if s.Shell != ShellPOSIX && s.Shell != ShellPowerShell {
		return s, badRequest("shell must be posix or powershell")
	}
	if s.OSFamily != "" && s.OSFamily != "linux" && s.OSFamily != "windows" {
		return s, badRequest("os_family must be linux, windows or empty")
	}
	if strings.TrimSpace(s.Script) == "" {
		return s, badRequest("script is required")
	}
	if s.TimeoutSec <= 0 {
		s.TimeoutSec = 300
	}
	if s.TimeoutSec > 3600 {
		return s, badRequest("timeout_sec must be at most 3600")
	}
	return s, nil
}

func (h *Handler) createScript(w http.ResponseWriter, r *http.Request) {
	var in scriptInput
	if err := decode(r, &in); err != nil {
		h.fail(w, err)
		return
	}
	s, err := in.toScript(r)
	if err == nil {
		s, err = h.Repo.CreateScript(r.Context(), s)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "validation_script.create", fmt.Sprintf("validation_script:%d", s.ID), map[string]any{"version": s.Version})
	writeJSON(w, http.StatusCreated, s)
}

// updateScript never edits in place: PUT stores a new version.
func (h *Handler) updateScript(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	var in scriptInput
	if err := decode(r, &in); err != nil {
		h.fail(w, err)
		return
	}
	s, err := in.toScript(r)
	if err == nil {
		err = h.refuseBuiltin(r.Context(), id)
	}
	if err == nil {
		s.ID = id
		s, err = h.Repo.AddScriptVersion(r.Context(), s)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "validation_script.update", fmt.Sprintf("validation_script:%d", id), map[string]any{"version": s.Version})
	writeJSON(w, http.StatusOK, s)
}

func (h *Handler) deleteScript(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		err = h.refuseBuiltin(r.Context(), id)
	}
	if err == nil {
		err = h.Repo.DeleteScript(r.Context(), id)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r, "validation_script.delete", fmt.Sprintf("validation_script:%d", id), nil)
	w.WriteHeader(http.StatusNoContent)
}
