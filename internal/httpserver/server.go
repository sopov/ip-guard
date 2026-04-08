package httpserver

import (
	"encoding/json"
	"fmt"
	"github.com/sopov/ip-guard/internal/decision"
	"github.com/sopov/ip-guard/internal/rules"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type Server struct {
	Store *rules.Store
	Cache *decision.Cache
}

type logEntry struct {
	Time    string `json:"time"`
	Remote  string `json:"remote"`
	IP      string `json:"ip"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Allowed bool   `json:"allowed"`
	Status  int    `json:"status"`
	Reason  string `json:"reason"`
}

type Status string

const (
	StatusOK    Status = "ok"
	StatusError Status = "error"
	StatusDeny  Status = "access denied"
)

type response struct {
	Status  Status `json:"status"`
	IP      string `json:"ip,omitempty"`
	Message any    `json:"message,omitempty"`
}

func (s *Server) jsonEncoder(w http.ResponseWriter, status int, v response) {
	w.WriteHeader(status)
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, "json_error", http.StatusInternalServerError)
	}
}

func clientIP(r *http.Request) netip.Addr {
	// prefer CF-Connecting-IP, then X-Forwarded-For, then X-Real-IP, then RemoteAddr
	if v := r.Header.Get("CF-Connecting-IP"); v != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
			return a
		}
	}

	if xxf := r.Header.Get("X-Forwarded-For"); xxf != "" {
		parts := strings.Split(xxf, ",")
		for _, p := range parts {
			if a, err := netip.ParseAddr(strings.TrimSpace(p)); err == nil {
				return a
			}
		}
	}

	if xr := r.Header.Get("X-Real-Ip"); xr != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(xr)); err == nil {
			return a
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		if a, err := netip.ParseAddr(host); err == nil {
			return a
		}
	}

	return netip.Addr{}
}

func (s *Server) log(w http.ResponseWriter, r *http.Request, allowed bool, status int, reason string) {
	ip := clientIP(r).String()

	e := logEntry{
		Time:    time.Now().UTC().Format(time.RFC3339Nano),
		Method:  r.Method,
		Path:    r.URL.Path,
		Remote:  r.RemoteAddr,
		IP:      ip,
		Allowed: allowed,
		Status:  status,
		Reason:  reason,
	}
	b, _ := json.Marshal(e)
	log.Println(string(b))
}

func (s *Server) customLog(msg string) {
	e := struct {
		Time string `json:"time"`
		Msg  string `json:"msg"`
	}{
		Time: time.Now().UTC().Format(time.RFC3339Nano),
		Msg:  msg,
	}
	b, _ := json.Marshal(e)
	log.Println(string(b))
}

func (s *Server) accessDenied(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintln(w, "Request blocked by security policy.")
	fmt.Fprintln(w, "-", clientIP(r).String())
	return
}
func (s *Server) Check(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !ip.IsValid() {
		s.jsonEncoder(w, http.StatusForbidden, response{
			Status:  StatusError,
			Message: "bad ip",
		})
		s.log(w, r, false, http.StatusForbidden, "no_ip")
		return
	}
	now := time.Now().UnixNano()
	if allow, cached := s.Cache.Get(ip, now); cached {
		if !allow {
			s.accessDenied(w, r)
			s.log(w, r, false, http.StatusForbidden, "forbidden (cached)")
			return
		}
		w.Header().Set("X-Auth-Result", "allow")

		w.WriteHeader(http.StatusOK)
		s.log(w, r, true, http.StatusOK, "ok (cached)")
		return
	}

	ok, err := s.Store.Decide(ip)
	if err != nil {
		s.jsonEncoder(w, http.StatusForbidden, response{
			Status:  StatusError,
			Message: "rules error",
		})
		s.log(w, r, false, http.StatusInternalServerError, "decide error")
		return
	}

	s.Cache.Set(ip, ok, now)

	if !ok {
		s.accessDenied(w, r)
		s.log(w, r, false, http.StatusForbidden, "forbidden")
		return
	}
	w.Header().Set("X-Auth-Result", "allow")
	s.jsonEncoder(w, http.StatusOK, response{
		Status:  StatusOK,
		Message: ip.String(),
	})
	s.log(w, r, true, http.StatusOK, "ok")
}

func (s *Server) Reload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.jsonEncoder(w, http.StatusMethodNotAllowed, response{
			Status:  StatusError,
			Message: "method not allowed, use POST",
		})
		return
	}

	if err := s.Store.Reload(); err != nil {
		s.jsonEncoder(w, http.StatusInternalServerError, response{
			Status:  StatusError,
			Message: err.Error(),
		})

		return
	}
	s.customLog("config reloaded")
	s.jsonEncoder(w, http.StatusOK, response{Status: StatusOK})
}

func (s *Server) Rules(w http.ResponseWriter, r *http.Request) {
	c := s.Store.Current()
	if c == nil {
		s.jsonEncoder(w, http.StatusInternalServerError, response{
			Status:  StatusError,
			Message: "No rules loaded",
		})
		return
	}
	type ruleView struct {
		DefaultAction rules.Action `json:"default_action"`
		Whitelist     []string     `json:"whitelist,omitempty"`
		Blacklist     []string     `json:"blacklist,omitempty"`
	}
	defaultAction := rules.ActionAllow
	if !c.DefaultAllow {
		defaultAction = rules.ActionDeny
	}

	view := ruleView{
		DefaultAction: defaultAction,
		Whitelist:     c.ExportAllow(),
		Blacklist:     c.ExportDeny(),
	}
	s.jsonEncoder(w, http.StatusOK, response{
		Status:  StatusOK,
		Message: &view,
	})
}

func (s *Server) Healthz(w http.ResponseWriter, r *http.Request) {
	s.jsonEncoder(w, http.StatusOK, response{
		Status: StatusOK,
	})
}
