import type {
  AppearanceConfig,
  AppearanceDensity,
  AppearanceRadiusStyle,
  AppearanceSurfaceStyle,
  AppearanceThemeStyle,
  AppearanceUpdate,
} from '../../shared/types';

export type AppearanceTheme = 'light' | 'dark';
export type AppearancePalette = Record<string, string>;

export const APPEARANCE_STORAGE_KEY = 'vantage-appearance';
export const MAX_APPEARANCE_IMAGE_BYTES = 5 * 1024 * 1024;
export const MAX_APPEARANCE_URL_LENGTH = 2048;
export const APPEARANCE_OVERLAY_MAX = 85;
export const APPEARANCE_BLUR_MAX = 40;
export const APPEARANCE_PANEL_OPACITY_MIN = 40;
export const APPEARANCE_PANEL_OPACITY_MAX = 100;
export const APPEARANCE_PANEL_BLUR_MAX = 32;

export const DEFAULT_APPEARANCE: AppearanceUpdate = {
  primaryColor: null,
  loginWallpaper: null,
  pageBackground: null,
  overlay: 40,
  blurPx: 0,
  mouseFollow: true,
  panelOpacity: 100,
  panelBlurPx: 12,
  radiusStyle: 'default',
  density: 'comfortable',
  surfaceStyle: 'crisp',
  themeStyle: 'vantage',
};

export interface AppearanceThemeOption {
  id: AppearanceThemeStyle;
  name: string;
  tagline: string;
  surfaceStyle: AppearanceSurfaceStyle;
  radiusStyle: AppearanceRadiusStyle;
  light: { bg: string; surface: string; sidebar: string; accent: string; line: string };
  dark: { bg: string; surface: string; sidebar: string; accent: string; line: string };
}

export const APPEARANCE_THEMES: AppearanceThemeOption[] = [
  {
    id: 'vantage',
    name: '经典仪表',
    tagline: '瑞士网格 · 平衡线条',
    surfaceStyle: 'crisp',
    radiusStyle: 'default',
    light: { bg: '#f7f7f4', surface: '#ffffff', sidebar: '#ffffff', accent: '#3f6b5b', line: '#d8ded9' },
    dark: { bg: '#161715', surface: '#1e201d', sidebar: '#181a17', accent: '#8fb3a3', line: '#343832' },
  },
  {
    id: 'nordic',
    name: '极简画廊',
    tagline: '细线圆徽 · 轻盈留白',
    surfaceStyle: 'flat',
    radiusStyle: 'soft',
    light: { bg: '#f1f5f9', surface: '#ffffff', sidebar: '#f8fafc', accent: '#25638f', line: '#dbe3ee' },
    dark: { bg: '#0f141b', surface: '#171f2a', sidebar: '#121922', accent: '#68a6d8', line: '#263344' },
  },
  {
    id: 'obsidian',
    name: '工业机柜',
    tagline: '粗线饰边 · 金属层次',
    surfaceStyle: 'elevated',
    radiusStyle: 'default',
    light: { bg: '#f2f1ee', surface: '#ffffff', sidebar: '#f9f8f5', accent: '#996228', line: '#cec9bf' },
    dark: { bg: '#0c0d0f', surface: '#15171b', sidebar: '#101215', accent: '#d19d62', line: '#373b44' },
  },
  {
    id: 'terminal',
    name: '工程蓝图',
    tagline: '方框图标 · 锐利标尺',
    surfaceStyle: 'crisp',
    radiusStyle: 'sharp',
    light: { bg: '#f3f4f3', surface: '#ffffff', sidebar: '#f7f8f7', accent: '#1d7a52', line: '#b6c4ba' },
    dark: { bg: '#0c0f0d', surface: '#141916', sidebar: '#0f1310', accent: '#48bf84', line: '#33473b' },
  },
  {
    id: 'porcelain',
    name: '温润纸感',
    tagline: '双环圆徽 · 柔和浮雕',
    surfaceStyle: 'elevated',
    radiusStyle: 'soft',
    light: { bg: '#f6f2ec', surface: '#fffdf9', sidebar: '#faf6f0', accent: '#2b6f6c', line: '#ddd3c5' },
    dark: { bg: '#191614', surface: '#231f1c', sidebar: '#1d1917', accent: '#6fb5b0', line: '#443c35' },
  },
];

export const APPEARANCE_PRESETS: { name: string; color: string }[] = [
  { name: '松绿', color: '#3f6b5b' },
  { name: '湖蓝', color: '#1971c2' },
  { name: '靛蓝', color: '#3b5bdb' },
  { name: '紫罗兰', color: '#7048e8' },
  { name: '玫红', color: '#c2255c' },
  { name: '琥珀', color: '#b35c1e' },
  { name: '石墨', color: '#495057' },
];

const HEX_COLOR_RE = /^#[0-9a-f]{6}$/;
const ASSET_URL_RE = /^\/api\/appearance\/assets\/[0-9a-f]{32}$/;
// Characters that could break out of a CSS url()/string context are rejected on
// both sides, even though the console only renders image URLs through <img src>.
const UNSAFE_URL_CHARS_RE = /["'()\\<>`\s\u0000-\u001f\u007f]/;

export function normalizeHexColor(value: string): string | null {
  const normalized = value.trim().toLowerCase();
  return HEX_COLOR_RE.test(normalized) ? normalized : null;
}

export function isAppearanceAssetURL(value: string): boolean {
  return ASSET_URL_RE.test(value);
}

export function isHttpImageURL(value: string): boolean {
  if (!value || value.length > MAX_APPEARANCE_URL_LENGTH || UNSAFE_URL_CHARS_RE.test(value)) return false;
  try {
    const parsed = new URL(value);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.hostname.length > 0 &&
      parsed.username === '' &&
      parsed.password === ''
    );
  } catch {
    return false;
  }
}

export function isAppearanceImageURL(value: string): boolean {
  return value.length <= MAX_APPEARANCE_URL_LENGTH && (isAppearanceAssetURL(value) || isHttpImageURL(value));
}

function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  const numeric = typeof value === 'number' && Number.isFinite(value) ? Math.round(value) : fallback;
  return Math.min(max, Math.max(min, numeric));
}

function imageValue(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed !== '' && isAppearanceImageURL(trimmed) ? trimmed : null;
}

function radiusValue(value: unknown): AppearanceRadiusStyle {
  return value === 'sharp' || value === 'soft' || value === 'default' ? value : DEFAULT_APPEARANCE.radiusStyle;
}

function densityValue(value: unknown): AppearanceDensity {
  return value === 'compact' || value === 'comfortable' ? value : DEFAULT_APPEARANCE.density;
}

function surfaceValue(value: unknown): AppearanceSurfaceStyle {
  return value === 'flat' || value === 'crisp' || value === 'elevated' ? value : DEFAULT_APPEARANCE.surfaceStyle;
}

function themeStyleValue(value: unknown): AppearanceThemeStyle {
  return value === 'vantage' || value === 'nordic' || value === 'obsidian' || value === 'terminal' || value === 'porcelain'
    ? value
    : DEFAULT_APPEARANCE.themeStyle;
}

/** Defensive normalization for values coming from the API or localStorage. */
export function sanitizeAppearance(input: unknown): AppearanceUpdate {
  const source = input && typeof input === 'object' ? (input as Record<string, unknown>) : {};
  return {
    primaryColor: typeof source.primaryColor === 'string' ? normalizeHexColor(source.primaryColor) : null,
    loginWallpaper: imageValue(source.loginWallpaper),
    pageBackground: imageValue(source.pageBackground),
    overlay: clampInt(source.overlay, 0, APPEARANCE_OVERLAY_MAX, DEFAULT_APPEARANCE.overlay),
    blurPx: clampInt(source.blurPx, 0, APPEARANCE_BLUR_MAX, DEFAULT_APPEARANCE.blurPx),
    mouseFollow: typeof source.mouseFollow === 'boolean' ? source.mouseFollow : DEFAULT_APPEARANCE.mouseFollow,
    panelOpacity: clampInt(source.panelOpacity, APPEARANCE_PANEL_OPACITY_MIN, APPEARANCE_PANEL_OPACITY_MAX, DEFAULT_APPEARANCE.panelOpacity),
    panelBlurPx: clampInt(source.panelBlurPx, 0, APPEARANCE_PANEL_BLUR_MAX, DEFAULT_APPEARANCE.panelBlurPx),
    radiusStyle: radiusValue(source.radiusStyle),
    density: densityValue(source.density),
    surfaceStyle: surfaceValue(source.surfaceStyle),
    themeStyle: themeStyleValue(source.themeStyle),
  };
}

export function appearanceUpdate(config: AppearanceUpdate): AppearanceUpdate {
  return {
    primaryColor: config.primaryColor,
    loginWallpaper: config.loginWallpaper,
    pageBackground: config.pageBackground,
    overlay: config.overlay,
    blurPx: config.blurPx,
    mouseFollow: config.mouseFollow,
    panelOpacity: config.panelOpacity,
    panelBlurPx: config.panelBlurPx,
    radiusStyle: config.radiusStyle,
    density: config.density,
    surfaceStyle: config.surfaceStyle,
    themeStyle: config.themeStyle,
  };
}

export function toAppearanceConfig(input: unknown): AppearanceConfig {
  const raw = input && typeof input === 'object' ? (input as Record<string, unknown>) : {};
  return {
    ...sanitizeAppearance(raw),
    updatedAt: typeof raw.updatedAt === 'number' && Number.isFinite(raw.updatedAt) ? raw.updatedAt : null,
  };
}

export function readCachedAppearance(): AppearanceUpdate | null {
  try {
    const raw = window.localStorage.getItem(APPEARANCE_STORAGE_KEY);
    if (!raw) return null;
    return sanitizeAppearance(JSON.parse(raw) as unknown);
  } catch {
    return null;
  }
}

export function writeCachedAppearance(config: AppearanceUpdate): void {
  try {
    window.localStorage.setItem(APPEARANCE_STORAGE_KEY, JSON.stringify(appearanceUpdate(config)));
  } catch {
    // Appearance persistence is optional when storage is unavailable.
  }
}

// ── Color derivation ───────────────────────────────────────────────────────

interface Rgb {
  r: number;
  g: number;
  b: number;
}

function parseHex(hex: string): Rgb {
  const value = hex.replace('#', '');
  return {
    r: parseInt(value.slice(0, 2), 16),
    g: parseInt(value.slice(2, 4), 16),
    b: parseInt(value.slice(4, 6), 16),
  };
}

function toHex({ r, g, b }: Rgb): string {
  const part = (channel: number) => Math.min(255, Math.max(0, Math.round(channel))).toString(16).padStart(2, '0');
  return `#${part(r)}${part(g)}${part(b)}`;
}

export function mixHex(from: string, to: string, amount: number): string {
  const a = parseHex(from);
  const b = parseHex(to);
  const t = Math.min(1, Math.max(0, amount));
  return toHex({ r: a.r + (b.r - a.r) * t, g: a.g + (b.g - a.g) * t, b: a.b + (b.b - a.b) * t });
}

function channelLuminance(channel: number): number {
  const value = channel / 255;
  return value <= 0.03928 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
}

export function relativeLuminance(hex: string): number {
  const { r, g, b } = parseHex(hex);
  return 0.2126 * channelLuminance(r) + 0.7152 * channelLuminance(g) + 0.0722 * channelLuminance(b);
}

export function contrastRatio(a: string, b: string): number {
  const la = relativeLuminance(a);
  const lb = relativeLuminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

const INK_LIGHT = '#ffffff';
const INK_DARK = '#141815';
const LIGHT_SURFACE = '#ffffff';
const DARK_SURFACE = '#1e201d';

function readableInk(background: string): string {
  return contrastRatio(background, INK_LIGHT) >= contrastRatio(background, INK_DARK) ? INK_LIGHT : INK_DARK;
}

/** Mixes toward black or white until the color reaches the requested contrast. */
function ensureContrast(color: string, against: string, minimum: number): string {
  if (contrastRatio(color, against) >= minimum) return color;
  const target = relativeLuminance(against) > 0.4 ? '#000000' : '#ffffff';
  for (let step = 1; step <= 20; step += 1) {
    const candidate = mixHex(color, target, step / 20);
    if (contrastRatio(candidate, against) >= minimum) return candidate;
  }
  return target;
}

export const PALETTE_VARIABLES = [
  '--primary',
  '--primary-hover',
  '--primary-ink',
  '--accent',
  '--accent-strong',
  '--accent-soft',
  '--accent-soft-strong',
  '--sidebar-active-bg',
] as const;

/**
 * Derives the accent/primary variables from one custom color for both themes.
 * Text-bearing tones are pushed to a readable contrast against their surfaces.
 */
export function buildAppearancePalette(primaryColor: string, theme: AppearanceTheme): AppearancePalette {
  const base = normalizeHexColor(primaryColor);
  if (!base) return {};
  if (theme === 'dark') {
    const accent = ensureContrast(base, DARK_SURFACE, 5);
    const accentSoft = mixHex(base, DARK_SURFACE, 0.8);
    const accentSoftStrong = mixHex(base, DARK_SURFACE, 0.68);
    const primary = mixHex(base, '#ffffff', 0.08);
    const primaryHover = mixHex(base, '#ffffff', 0.18);
    return {
      '--primary': primary,
      '--primary-hover': primaryHover,
      '--primary-ink': readableInk(primary),
      '--accent': accent,
      '--accent-strong': ensureContrast(mixHex(accent, '#ffffff', 0.2), DARK_SURFACE, 7),
      '--accent-soft': accentSoft,
      '--accent-soft-strong': accentSoftStrong,
      '--sidebar-active-bg': accentSoft,
    };
  }
  const accent = ensureContrast(base, LIGHT_SURFACE, 3);
  const accentSoft = mixHex(base, LIGHT_SURFACE, 0.9);
  const accentSoftStrong = mixHex(base, LIGHT_SURFACE, 0.82);
  const primaryHover = mixHex(base, '#000000', 0.14);
  return {
    '--primary': base,
    '--primary-hover': primaryHover,
    '--primary-ink': readableInk(base),
    '--accent': accent,
    '--accent-strong': ensureContrast(mixHex(base, '#000000', 0.2), accentSoft, 4.6),
    '--accent-soft': accentSoft,
    '--accent-soft-strong': accentSoftStrong,
    '--sidebar-active-bg': accentSoft,
  };
}

export function currentAppearanceTheme(): AppearanceTheme {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

/** Applies palette and background CSS custom properties to <html>. */
export function applyAppearanceToDocument(config: AppearanceUpdate): void {
  const root = document.documentElement;
  const palette = config.primaryColor ? buildAppearancePalette(config.primaryColor, currentAppearanceTheme()) : null;
  for (const variable of PALETTE_VARIABLES) {
    const value = palette?.[variable];
    if (value) root.style.setProperty(variable, value);
    else root.style.removeProperty(variable);
  }
  const overlay = Math.min(APPEARANCE_OVERLAY_MAX, Math.max(0, Math.round(config.overlay)));
  const blur = Math.min(APPEARANCE_BLUR_MAX, Math.max(0, Math.round(config.blurPx)));
  const panelOpacity = Math.min(
    APPEARANCE_PANEL_OPACITY_MAX,
    Math.max(APPEARANCE_PANEL_OPACITY_MIN, Math.round(config.panelOpacity ?? DEFAULT_APPEARANCE.panelOpacity)),
  );
  const panelBlur = Math.min(APPEARANCE_PANEL_BLUR_MAX, Math.max(0, Math.round(config.panelBlurPx ?? DEFAULT_APPEARANCE.panelBlurPx)));
  root.style.setProperty('--appearance-overlay', `${overlay}%`);
  root.style.setProperty('--appearance-overlay-alpha', String(overlay / 100));
  root.style.setProperty('--appearance-blur', `${blur}px`);
  root.style.setProperty('--appearance-panel-opacity', `${panelOpacity}%`);
  root.style.setProperty('--appearance-panel-soft-opacity', `${Math.max(35, panelOpacity - 6)}%`);
  root.style.setProperty('--appearance-panel-blur', `${panelBlur}px`);
  root.style.setProperty('--appearance-overlay-opacity', `${Math.max(84, panelOpacity)}%`);
  root.style.setProperty('--appearance-overlay-blur', `${Math.max(12, panelBlur)}px`);
  root.dataset.appBg = config.pageBackground ? 'true' : 'false';
  root.dataset.loginBg = config.loginWallpaper ? 'true' : 'false';
  root.dataset.mouseFollow = config.mouseFollow ? 'true' : 'false';
  root.dataset.panelGlass = panelOpacity < 100 ? 'true' : 'false';
  root.dataset.radiusStyle = config.radiusStyle ?? DEFAULT_APPEARANCE.radiusStyle;
  root.dataset.density = config.density ?? DEFAULT_APPEARANCE.density;
  root.dataset.surfaceStyle = config.surfaceStyle ?? DEFAULT_APPEARANCE.surfaceStyle;
  root.dataset.themeStyle = config.themeStyle ?? DEFAULT_APPEARANCE.themeStyle;
}

/** Applies the cached config before React renders to avoid a wallpaper/palette flash. */
export function applyCachedAppearance(): AppearanceUpdate {
  const cached = readCachedAppearance() ?? DEFAULT_APPEARANCE;
  applyAppearanceToDocument(cached);
  return cached;
}
