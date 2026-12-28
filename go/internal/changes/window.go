package changes

// ConfirmWindow computes the effective confirmation window for a mode.
// Demo mode accepts arbitrary seconds; live mode rounds up to whole minutes
// because VyOS commit-confirm only understands integer minutes.
func ConfirmWindow(mode string, configuredSeconds int) (seconds int, minutes int) {
	safe := configuredSeconds
	if safe < 1 {
		safe = 1
	}
	if mode == ModeLive {
		minutes = (safe + 59) / 60
		if minutes < 1 {
			minutes = 1
		}
		return minutes * 60, minutes
	}
	return safe, 0
}
