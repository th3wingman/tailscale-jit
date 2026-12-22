package jithttp

import (
	"github.com/atoonk/tailscale-jit/jitd/internal/jit"
	"net/http"
)

const notificationsPath = "/admin/integrations/notifications"

func (s *Server) notificationRoutes(mux *http.ServeMux) {
	type channel struct {
		ID, Name, Key string
		Enabled       bool
	}
	var channels []channel
	if s.Slack != nil {
		channels = append(channels, channel{ID: "slack", Name: "Slack", Key: jit.SlackNotifications})
	}
	if s.Mobile != nil {
		channels = append(channels, channel{ID: "mobile", Name: "Tailscale Android", Key: jit.MobileNotifications})
	}
	mux.HandleFunc("GET "+notificationsPath, s.adminPage(func(w http.ResponseWriter, r *http.Request, _ jit.Identity) {
		rows := make([]channel, 0, len(channels))
		for _, ch := range channels {
			enabled, err := s.Svc.Store.NotificationsEnabled(ch.Key)
			if err != nil {
				http.Error(w, "Cannot load notification settings.", 500)
				return
			}
			ch.Enabled = enabled
			rows = append(rows, ch)
		}
		s.renderAdmin(w, r, "notifications", "Approval notifications", "integrations/notifications", rows)
	}))
	for _, ch := range channels {
		mux.HandleFunc("POST "+notificationsPath+"/"+ch.ID, s.withAdmin(func(w http.ResponseWriter, r *http.Request, id jit.Identity) {
			r.Body = http.MaxBytesReader(w, r.Body, 1024)
			if r.ParseForm() != nil || len(r.PostForm) != 1 || len(r.PostForm["enabled"]) != 1 {
				http.Error(w, "Expected one notification setting.", 400)
				return
			}
			value := r.PostForm.Get("enabled")
			if value != "true" && value != "false" {
				http.Error(w, "Invalid notification setting.", 400)
				return
			}
			enabled := value == "true"
			if err := s.Svc.Store.PutSetting(ch.Key, enabled); err != nil {
				http.Error(w, "Cannot save notification setting.", 500)
				return
			}
			s.Log.Info("approval notifications changed", "channel", ch.ID, "enabled", enabled, "by", id.Actor())
			if ch.ID == "mobile" {
				s.Mobile.RefreshNotifications()
			} else if enabled {
				s.Slack.ResumeNotifications()
			}
			http.Redirect(w, r, notificationsPath, http.StatusSeeOther)
		}))
	}
}
