package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/store"
)

// Provider is an external identity provider (OIDC now, SAML later).
//
// The split of responsibilities: a Provider speaks the protocol (redirect
// to the IdP, validate what comes back) and reports *who* the user is and
// which claim values they carry. The Service does everything that is the
// same for every protocol: map claims to roles, create/update the user,
// start the session, write audit entries.
//
// To add SAML: implement Provider with github.com/crewjam/saml, register
// it in New, and route its ACS endpoint (SAML posts back with a form POST,
// so it needs a POST callback route that is exempt from the CSRF header
// check; the signed assertion is its own CSRF protection).
type Provider interface {
	// Name is the URL segment (/auth/<name>/login), the User.Source of
	// users it creates, and the RoleMapping.Provider it uses.
	Name() string
	// DisplayName is what the login button says.
	DisplayName() string
	// BeginLogin redirects the browser to the IdP. returnTo has already
	// been validated as a local path.
	BeginLogin(w http.ResponseWriter, r *http.Request, returnTo string) error
	// CompleteLogin validates the IdP's response to the callback URL and
	// returns the identity plus the returnTo given to BeginLogin.
	CompleteLogin(w http.ResponseWriter, r *http.Request) (id Identity, returnTo string, err error)
}

// Identity is what a Provider learned about the user.
type Identity struct {
	Subject     string // stable unique id at the IdP ("sub")
	Username    string // preferred login name
	DisplayName string
	Email       string
	ClaimValues []string // values of the configured role claim
}

// mapRoles applies role mappings to a user's claim values. It is a pure
// function so it can be tested exhaustively.
//
//   - only mappings for this provider (or with Provider "") apply;
//   - Scope "" grants a global role;
//   - Scope "group:<name>" grants the role on that group; unknown group
//     names are reported in unknownGroups and otherwise ignored;
//   - for each group only the highest role is kept.
func mapRoles(provider string, mappings []model.RoleMapping, claimValues []string, groups []model.Group) (roles []model.Role, groupRoles []model.RoleBinding, unknownGroups []string) {
	have := make(map[string]bool, len(claimValues))
	for _, v := range claimValues {
		have[v] = true
	}
	groupByName := make(map[string]int64, len(groups))
	for _, g := range groups {
		groupByName[g.Name] = g.ID
	}
	global := map[model.Role]bool{}
	perGroup := map[int64]model.Role{}
	var groupOrder []int64
	for _, m := range mappings {
		if m.Provider != "" && m.Provider != provider {
			continue
		}
		if !have[m.ClaimValue] || m.Role.Rank() == 0 {
			continue
		}
		switch {
		case m.Scope == "":
			if !global[m.Role] {
				global[m.Role] = true
				roles = append(roles, m.Role)
			}
		case strings.HasPrefix(m.Scope, "group:"):
			name := strings.TrimPrefix(m.Scope, "group:")
			gid, ok := groupByName[name]
			if !ok {
				unknownGroups = append(unknownGroups, name)
				continue
			}
			cur, seen := perGroup[gid]
			if !seen {
				groupOrder = append(groupOrder, gid)
			}
			if m.Role.Rank() > cur.Rank() {
				perGroup[gid] = m.Role
			}
		}
	}
	for _, gid := range groupOrder {
		id := gid
		groupRoles = append(groupRoles, model.RoleBinding{Role: perGroup[gid], GroupID: &id})
	}
	return roles, groupRoles, unknownGroups
}

var errUserDisabled = errors.New("user is disabled")

// externalLogin maps an Identity's claims to roles and creates or updates
// the matching user. Roles are *replaced* on every login so that removing
// someone from an IdP group takes effect the next time they sign in.
func (s *Service) externalLogin(ctx context.Context, source string, id Identity) (model.User, error) {
	if id.Subject == "" {
		return model.User{}, errors.New("identity has no subject")
	}
	dbMappings, err := s.store.ListRoleMappings(ctx)
	if err != nil {
		return model.User{}, err
	}
	mappings := append([]model.RoleMapping{}, dbMappings...)
	if source == "oidc" {
		mappings = append(mappings, s.cfg.OIDC.Mappings...)
	}
	groups, err := s.store.ListGroups(ctx)
	if err != nil {
		return model.User{}, err
	}
	roles, groupRoles, unknown := mapRoles(source, mappings, id.ClaimValues, groups)
	if len(unknown) > 0 {
		s.log.Warn("role mapping names unknown groups", "groups", unknown)
	}
	if roles == nil {
		roles = []model.Role{}
	}

	u, err := s.store.GetUserBySubject(ctx, source, id.Subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		u, err = s.createExternalUser(ctx, source, id, roles)
		if err != nil {
			return model.User{}, err
		}
	case err != nil:
		return model.User{}, err
	default:
		if u.Disabled {
			return model.User{}, errUserDisabled
		}
		u.DisplayName, u.Email, u.Roles = id.DisplayName, id.Email, roles
		if u, err = s.store.UpdateUser(ctx, u); err != nil {
			return model.User{}, err
		}
	}
	if err := s.store.SetUserGroupRoles(ctx, u.ID, groupRoles); err != nil {
		return model.User{}, err
	}
	u.GroupRoles = groupRoles
	return u, nil
}

// createExternalUser inserts a new SSO user. If the preferred username is
// taken (say, by a local account), it falls back to "<name>@<source>" and
// then to the subject, rather than failing the login or merging accounts:
// silently merging would let whoever controls the IdP take over a local
// admin with the same name.
func (s *Service) createExternalUser(ctx context.Context, source string, id Identity, roles []model.Role) (model.User, error) {
	base := id.Username
	if base == "" {
		base = id.Email
	}
	if base == "" {
		base = id.Subject
	}
	candidates := []string{base, base + "@" + source, source + ":" + id.Subject}
	var lastErr error
	for _, name := range candidates {
		u, err := s.store.CreateUser(ctx, model.User{
			Username: name, DisplayName: id.DisplayName, Email: id.Email,
			Source: source, Subject: id.Subject, Roles: roles,
		}, "")
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, store.ErrConflict) {
			return model.User{}, err
		}
		lastErr = err
	}
	return model.User{}, fmt.Errorf("no free username for %s subject: %w", source, lastErr)
}

// safeReturnTo accepts only local absolute paths so the login flow can't
// be abused as an open redirect ("//evil.com" and "/\evil.com" are
// treated by browsers as other hosts).
func safeReturnTo(s string) string {
	if s == "" || s[0] != '/' || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") || strings.ContainsAny(s, "\r\n") {
		return "/"
	}
	return s
}
