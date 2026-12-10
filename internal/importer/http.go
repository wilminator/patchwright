package importer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/api"
	"github.com/wilminator/patchwright/internal/auth"
	"github.com/wilminator/patchwright/internal/model"
)

// Routes registers the import endpoints (docs/api.md "Discovery") under
// /api/v1. Everything is admin-only: importing creates servers and reads
// directory/cloud credentials, both global-admin powers in Patchwright.
func (s *Service) Routes(mux *http.ServeMux) {
	const v = "/api/v1"
	h := func(pattern string, fn func(w http.ResponseWriter, r *http.Request, p auth.Principal) error) {
		mux.Handle(pattern, auth.Require(model.RoleAdmin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, _ := auth.FromContext(r.Context())
			if err := fn(w, r, p); err != nil {
				writeErr(w, err)
			}
		})))
	}
	h("GET "+v+"/import-sources", s.listSources)
	h("POST "+v+"/import-sources", s.createSource)
	h("GET "+v+"/import-sources/{id}", s.getSource)
	h("PATCH "+v+"/import-sources/{id}", s.patchSource)
	h("DELETE "+v+"/import-sources/{id}", s.deleteSource)
	h("POST "+v+"/import-sources/{id}/preview", s.previewSourceHTTP)
	h("POST "+v+"/import-sources/{id}/apply", s.applySourceHTTP)
	h("POST "+v+"/import/csv/preview", s.previewCSVHTTP)
	h("POST "+v+"/import/csv/apply", s.applyCSVHTTP)
	h("GET "+v+"/import/csv/template", s.csvTemplate)
	h("GET "+v+"/import-runs", s.listRuns)
	h("GET "+v+"/import-runs/{id}", s.getRun)
}

// writeErr maps the importer's caller errors to 400 and defers the rest
// to the API's standard mapping (404 / 409 / 500).
func writeErr(w http.ResponseWriter, err error) {
	var in InputError
	if errors.As(err, &in) || errors.Is(err, ErrUnknownKind) {
		auth.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	api.WriteErr(w, err)
}

// nullableID distinguishes "absent" from null in PATCH bodies.
type nullableID struct {
	Set   bool
	Value *int64
}

func (n *nullableID) UnmarshalJSON(b []byte) error {
	n.Set = true
	if strings.TrimSpace(string(b)) == "null" {
		return nil
	}
	return json.Unmarshal(b, &n.Value)
}

type sourceInput struct {
	Name            *string          `json:"name"`
	Kind            *string          `json:"kind"`
	Settings        *json.RawMessage `json:"settings"`
	CredentialID    nullableID       `json:"credential_id"`
	ProviderID      nullableID       `json:"provider_id"`
	Defaults        *ApplyOptions    `json:"defaults"`
	IntervalMinutes *int             `json:"interval_minutes"`
	AutoAdd         *bool            `json:"auto_add"`
}

func (in sourceInput) applyTo(c *SourceConfig) {
	if in.Name != nil {
		c.Name = strings.TrimSpace(*in.Name)
	}
	if in.Settings != nil {
		c.Settings = *in.Settings
	}
	if in.CredentialID.Set {
		c.CredentialID = in.CredentialID.Value
	}
	if in.ProviderID.Set {
		c.ProviderID = in.ProviderID.Value
	}
	if in.Defaults != nil {
		c.Defaults = *in.Defaults
	}
	if in.IntervalMinutes != nil {
		if *in.IntervalMinutes != c.IntervalMinutes {
			c.NextRunAt = nil // reschedule from now
		}
		c.IntervalMinutes = *in.IntervalMinutes
	}
	if in.AutoAdd != nil {
		c.AutoAdd = *in.AutoAdd
	}
}

// withLastRun attaches the last run's summary (not its items) for lists.
func (s *Service) withLastRun(r *http.Request, c SourceConfig) SourceConfig {
	if c.LastRunID != nil {
		if run, err := s.Store.GetRun(r.Context(), *c.LastRunID); err == nil {
			run.Items, run.Missing = nil, nil
			c.LastRun = &run
		}
	}
	return c
}

func (s *Service) listSources(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	list, err := s.Store.ListSources(r.Context())
	if err != nil {
		return err
	}
	for i := range list {
		list[i] = s.withLastRun(r, list[i])
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": list, "kinds": Kinds()})
	return nil
}

func (s *Service) getSource(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	c, err := s.Store.GetSource(r.Context(), id)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, s.withLastRun(r, c))
	return nil
}

func (s *Service) createSource(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in sourceInput
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	var c SourceConfig
	if in.Kind != nil {
		c.Kind = *in.Kind
	}
	in.applyTo(&c)
	if err := s.ValidateSource(r.Context(), c); err != nil {
		return badInput(err)
	}
	out, err := s.Store.CreateSource(r.Context(), c)
	if err != nil {
		return err
	}
	s.audit(r.Context(), p.Username, "import_source.create", fmt.Sprintf("import-source:%d", out.ID), out)
	api.WriteJSON(w, http.StatusCreated, out)
	return nil
}

func (s *Service) patchSource(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	var in sourceInput
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	c, err := s.Store.GetSource(r.Context(), id)
	if err != nil {
		return err
	}
	if in.Kind != nil && *in.Kind != c.Kind {
		return api.BadRequest("kind cannot be changed; create a new source")
	}
	in.applyTo(&c)
	if err := s.ValidateSource(r.Context(), c); err != nil {
		return badInput(err)
	}
	out, err := s.Store.UpdateSource(r.Context(), c)
	if err != nil {
		return err
	}
	s.audit(r.Context(), p.Username, "import_source.update", fmt.Sprintf("import-source:%d", id), out)
	api.WriteJSON(w, http.StatusOK, out)
	return nil
}

func (s *Service) deleteSource(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	if err := s.Store.DeleteSource(r.Context(), id); err != nil {
		return err
	}
	// Servers it imported stay (and keep their links, with source_id
	// cleared): deleting a source must never remove managed servers.
	s.audit(r.Context(), p.Username, "import_source.delete", fmt.Sprintf("import-source:%d", id), nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) previewSourceHTTP(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.Store.GetSource(r.Context(), id); err != nil {
		return err
	}
	run, err := s.PreviewSource(r.Context(), id, p.Username, "manual")
	if err != nil {
		// The source (AD, cloud API) failed, not us: 502 tells the admin
		// to look at the connection settings.
		var in InputError
		if errors.As(err, &in) || errors.Is(err, ErrUnknownKind) {
			return err
		}
		auth.WriteError(w, http.StatusBadGateway, "source_error", err.Error())
		return nil
	}
	api.WriteJSON(w, http.StatusOK, run)
	return nil
}

// applyInput is the body of both apply endpoints. Candidates are the keys
// from the preview's items.
type applyInput struct {
	RunID      int64         `json:"run_id"`
	Candidates []string      `json:"candidates"`
	Options    *ApplyOptions `json:"options"`
}

func (s *Service) applySourceHTTP(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	var in applyInput
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	if len(in.Candidates) == 0 {
		return api.BadRequest("candidates must list at least one key")
	}
	run, err := s.Apply(r.Context(), ApplyRequest{SourceID: &id, RunID: in.RunID, Keys: in.Candidates, Options: in.Options, Actor: p.Username})
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, run)
	return nil
}

// previewCSVHTTP accepts the file as multipart/form-data (field "file",
// what a browser upload sends) or as a raw text/csv body (curl
// --data-binary @servers.csv).
func (s *Service) previewCSVHTTP(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	r.Body = http.MaxBytesReader(w, r.Body, MaxCSVBytes+64<<10)
	var body io.Reader = r.Body
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt == "multipart/form-data" {
		f, _, err := r.FormFile("file")
		if err != nil {
			return api.BadRequest("multipart field \"file\" is required: %v", err)
		}
		defer f.Close()
		body = f
	}
	cands, err := ParseCSV(body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return api.BadRequest("file is larger than %d MiB", MaxCSVBytes>>20)
		}
		return api.BadRequest("csv: %v", err)
	}
	run, err := s.Preview(r.Context(), nil, OriginCSV, cands, p.Username, "manual", time.Time{})
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, run)
	return nil
}

func (s *Service) applyCSVHTTP(w http.ResponseWriter, r *http.Request, p auth.Principal) error {
	var in applyInput
	if err := api.DecodeJSON(w, r, &in); err != nil {
		return err
	}
	if in.RunID == 0 {
		return api.BadRequest("run_id of the CSV preview is required")
	}
	if len(in.Candidates) == 0 {
		return api.BadRequest("candidates must list at least one key")
	}
	run, err := s.Apply(r.Context(), ApplyRequest{RunID: in.RunID, Keys: in.Candidates, Options: in.Options, Actor: p.Username})
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, run)
	return nil
}

func (s *Service) csvTemplate(w http.ResponseWriter, _ *http.Request, _ auth.Principal) error {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="patchwright-servers.csv"`)
	_, _ = io.WriteString(w, CSVTemplate)
	return nil
}

func (s *Service) listRuns(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	var src *int64
	if v := r.URL.Query().Get("source_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return api.BadRequest("invalid source_id %q", v)
		}
		src = &id
	}
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return api.BadRequest("limit must be an integer from 1 to 500")
		}
		limit = n
	}
	runs, err := s.Store.ListRuns(r.Context(), src, limit)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, api.Items(runs))
	return nil
}

func (s *Service) getRun(w http.ResponseWriter, r *http.Request, _ auth.Principal) error {
	id, err := api.PathID(r, "id")
	if err != nil {
		return err
	}
	run, err := s.Store.GetRun(r.Context(), id)
	if err != nil {
		return err
	}
	api.WriteJSON(w, http.StatusOK, run)
	return nil
}
