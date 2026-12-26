import type { OperatingMode } from '../../shared/types';

export interface ConfirmWindow {
  /** Effective confirmation window exposed to the UI, in seconds. */
  seconds: number;
  /** Only present for live mode: the integer minute value accepted by VyOS commit-confirm. */
  minutes?: number;
}

export function confirmWindow(mode: OperatingMode, configuredSeconds: number): ConfirmWindow {
  const safeSeconds = Math.max(1, Math.floor(configuredSeconds));
  if (mode === 'live') {
    // VyOS /configure confirm_time is an integer number of minutes (and 0 disables the timer).
    // Round up so the router's soft-rollback timer never fires before the console countdown.
    const minutes = Math.max(1, Math.ceil(safeSeconds / 60));
    return { seconds: minutes * 60, minutes };
  }
  return { seconds: safeSeconds };
}
