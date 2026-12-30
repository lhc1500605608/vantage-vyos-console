import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/manrope';
import '@fontsource-variable/jetbrains-mono';
import './styles/base.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/auth.css';
import './styles/overview.css';
import './styles/network.css';
import './styles/audit.css';
import './styles/security.css';
import './styles/system.css';
import './styles/features.css';
import './styles/container.css';
import './styles/vpn.css';
import './styles/appearance.css';
import App from './App';
import { applyCachedAppearance } from './lib/appearance';

try {
  const saved = localStorage.getItem('vantage-theme');
  if (saved === 'dark' || saved === 'light') document.documentElement.dataset.theme = saved;
} catch {
  // Local storage may be unavailable in hardened browser profiles.
}
applyCachedAppearance();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
