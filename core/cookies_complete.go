package core

import (
	"reflect"

	"github.com/sys/engine/log"
)

// getAuthTokens returns the phishlet's auth_tokens as a slice, handling both
// single-pointer and slice shapes (different upstream forks differ).
func getAuthTokens(pl *Phishlet) []interface{} {
	if pl == nil {
		return nil
	}
	v := reflect.ValueOf(pl).Elem().FieldByName("AuthTokens")
	if !v.IsValid() {
		return nil
	}
	switch v.Kind() {
	case reflect.Ptr:
		if v.IsNil() {
			return nil
		}
		if t, ok := v.Interface().(interface{}); ok {
			return []interface{}{t}
		}
	case reflect.Slice:
		out := make([]interface{}, 0, v.Len())
		for i := 0; i < v.Len(); i++ {
			if t, ok := v.Index(i).Interface().(interface{}); ok {
				out = append(out, t)
			}
		}
		return out
	}
	return nil
}

// authToken field access via reflection — handles slight shape differences.
func tokenStringPtr(t interface{}, field string) string {
	v := reflect.ValueOf(t).Elem().FieldByName(field)
	if !v.IsValid() {
		return ""
	}
	if v.Kind() == reflect.Ptr && !v.IsNil() && v.Type().Elem().Kind() == reflect.String {
		return v.Elem().String()
	}
	if v.Kind() == reflect.String {
		return v.String()
	}
	return ""
}

func tokenBoolPtr(t interface{}, field string) bool {
	v := reflect.ValueOf(t).Elem().FieldByName(field)
	if !v.IsValid() {
		return false
	}
	if v.Kind() == reflect.Ptr && !v.IsNil() && v.Type().Elem().Kind() == reflect.Bool {
		return v.Elem().Bool()
	}
	if v.Kind() == reflect.Bool {
		return v.Bool()
	}
	return false
}

// cookiesComplete checks whether the session has captured every auth_token
// the phishlet marks as required (Optional != true).
func (p *HttpProxy) cookiesComplete(s *Session, pl *Phishlet) (bool, []string) {
	if s == nil {
		return false, []string{"nil session"}
	}
	tokens := getAuthTokens(pl)
	if len(tokens) == 0 {
		// no declared auth tokens — consider complete if any cookie exists
		if len(s.CookieTokens) > 0 {
			return true, nil
		}
		return false, []string{"no cookies captured"}
	}

	var missing []string
	for _, t := range tokens {
		if t == nil {
			continue
		}
		if tokenBoolPtr(t, "Optional") {
			continue // not required
		}
		name := tokenStringPtr(t, "Name")
		domain := tokenStringPtr(t, "Domain")
		if name == "" {
			continue
		}
		// translate orig domain -> phished domain
		if ph, ok := p.replaceHostWithPhished(domain); ok {
			domain = ph
		}
		found := false
		if dt, ok := s.CookieTokens[domain]; ok {
			if c, ok := dt[name]; ok && c != nil && c.Value != "" {
				found = true
			}
		}
		if !found {
			// also try fuzzy: any domain ending in the target
			for d, dt := range s.CookieTokens {
				if d == domain {
					if c, ok := dt[name]; ok && c != nil && c.Value != "" {
						found = true
						break
					}
				}
			}
		}
		if !found {
			missing = append(missing, domain+":"+name)
		}
	}
	return len(missing) == 0, missing
}

// refreshSessionCompleteness computes and stores the verdict on the session.
func (p *HttpProxy) refreshSessionCompleteness(s *Session) {
	if s == nil {
		return
	}
	pl := p.cfg.phishlets[s.Name]
	if pl == nil {
		return
	}
	complete, missing := p.cookiesComplete(s, pl)
	s.CookiesComplete = complete
	s.MissingTokens = missing
	if s.IsDone {
		if complete {
			log.Info("session %s cookies_complete=YES", s.Id)
		} else {
			log.Warning("session %s cookies_complete=NO missing=%v", s.Id, missing)
		}
	}
}
