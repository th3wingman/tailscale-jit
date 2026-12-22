package jit

// A missing preference preserves delivery on upgrades. Keep separate keys so
// changing one integration never overwrites another admin's change to the other.
const (
	SlackNotifications  = "notifications.slack.enabled"
	MobileNotifications = "notifications.mobile.enabled"
)

func (s *Store) NotificationsEnabled(key string) (bool, error) {
	enabled := true
	_, err := s.GetSetting(key, &enabled)
	return enabled && err == nil, err
}
