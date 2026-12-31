import {
  useCallback,
  useEffect,
  useId,
  useRef,
  type ReactNode,
} from 'react';
import { createPortal } from 'react-dom';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Info,
  LoaderCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
  type LucideIcon,
} from 'lucide-react';
import { cx } from '../lib/format';

export function Badge({
  children,
  tone = 'neutral',
  dot = false,
  className,
}: {
  children: ReactNode;
  tone?: string;
  dot?: boolean;
  className?: string;
}) {
  return (
    <span className={cx('badge', `badge-${tone}`, className)}>
      {dot && <span className="badge-dot" aria-hidden="true" />}
      {children}
    </span>
  );
}

export function Spinner({ size = 16 }: { size?: number }) {
  return <LoaderCircle size={size} className="spin" aria-hidden="true" />;
}

export function Switch({
  checked,
  onChange,
  disabled = false,
  loading = false,
  label,
  title,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  loading?: boolean;
  label: string;
  title?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={title ?? label}
      className={cx('switch', checked && 'is-on', loading && 'is-loading')}
      disabled={disabled || loading}
      onClick={(event) => {
        event.stopPropagation();
        onChange(!checked);
      }}
    >
      <span className="switch-knob" />
    </button>
  );
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  className,
}: {
  options: { value: T; label: string; count?: number; icon?: LucideIcon }[];
  value: T;
  onChange: (next: T) => void;
  ariaLabel: string;
  className?: string;
}) {
  return (
    <div className={cx('segmented', className)} role="tablist" aria-label={ariaLabel}>
      {options.map((option) => {
        const Icon = option.icon;
        return (
          <button
            key={option.value}
            type="button"
            role="tab"
            aria-selected={value === option.value}
            className={cx('segmented-item', value === option.value && 'is-active')}
            onClick={() => onChange(option.value)}
          >
            {Icon && <Icon size={14} />}
            <span>{option.label}</span>
            {option.count !== undefined && <span className="segmented-count">{option.count}</span>}
          </button>
        );
      })}
    </div>
  );
}

export function Notice({
  tone = 'info',
  title,
  children,
  action,
  compact = false,
}: {
  tone?: 'info' | 'warning' | 'danger' | 'success';
  title?: string;
  children: ReactNode;
  action?: ReactNode;
  compact?: boolean;
}) {
  const Icon = tone === 'warning' ? AlertTriangle : tone === 'danger' ? ShieldAlert : tone === 'success' ? CheckCircle2 : Info;
  return (
    <div className={cx('notice', `notice-${tone}`, compact && 'notice-compact')} role={tone === 'danger' ? 'alert' : 'note'}>
      <Icon size={17} className="notice-icon" />
      <div className="notice-body">
        {title && <strong>{title}</strong>}
        <div>{children}</div>
      </div>
      {action && <div className="notice-action">{action}</div>}
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  compact = false,
}: {
  icon: LucideIcon;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
}) {
  return (
    <div className={cx('empty-state', compact && 'empty-state-compact')}>
      <span className="empty-icon">
        <Icon size={24} strokeWidth={1.8} />
      </span>
      <h3>{title}</h3>
      {description && <p>{description}</p>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

export function LoadingState({ label = '正在加载数据…', rows = 3 }: { label?: string; rows?: number }) {
  return (
    <div className="loading-state" aria-busy="true" aria-live="polite">
      <div className="loading-banner">
        <Spinner size={17} />
        <span>{label}</span>
      </div>
      <div className="skeleton-stack">
        {Array.from({ length: rows }).map((_, index) => (
          <div key={index} className="skeleton-line" style={{ width: `${[88, 72, 81, 64][index % 4]}%` }} />
        ))}
      </div>
    </div>
  );
}

export function InlineLoading({ label = '加载中…' }: { label?: string }) {
  return (
    <div className="inline-loading">
      <Spinner size={16} />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="error-state" role="alert">
      <span className="error-icon">
        <AlertCircle size={24} />
      </span>
      <div>
        <h3>暂时无法获取数据</h3>
        <p>{message}</p>
      </div>
      {onRetry && (
        <button type="button" className="btn btn-secondary btn-sm" onClick={onRetry}>
          <RefreshCw size={14} />
          重试
        </button>
      )}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  /** @deprecated Decorative eyebrow labels are no longer rendered. */
  eyebrow?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="page-head">
      <div className="page-head-copy">
        <h1 className="page-title">{title}</h1>
        {description && (
          <p className="page-desc" title={typeof description === 'string' ? description : undefined}>
            {description}
          </p>
        )}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function SearchInput({
  value,
  onChange,
  placeholder = '搜索…',
  ariaLabel = '搜索',
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <div className={cx('search-field', className)}>
      <Search size={16} aria-hidden="true" />
      <input
        type="search"
        aria-label={ariaLabel}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        spellCheck={false}
      />
      {value && (
        <button type="button" className="search-clear" aria-label="清除搜索" onClick={() => onChange('')}>
          <X size={14} />
        </button>
      )}
    </div>
  );
}

function pageNumbers(current: number, total: number): (number | 'ellipsis')[] {
  if (total <= 7) return Array.from({ length: total }, (_, index) => index + 1);
  const pages: (number | 'ellipsis')[] = [1];
  const start = Math.max(2, current - 1);
  const end = Math.min(total - 1, current + 1);
  if (start > 2) pages.push('ellipsis');
  for (let p = start; p <= end; p += 1) pages.push(p);
  if (end < total - 1) pages.push('ellipsis');
  pages.push(total);
  return pages;
}

export function Pagination({
  page,
  pageSize,
  total,
  totalPages,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
  onPage: (page: number) => void;
}) {
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const to = Math.min(total, page * pageSize);
  return (
    <div className="pagination">
      <span className="pagination-summary">
        显示 <strong>{from}–{to}</strong>，共 <strong>{total}</strong> 条
      </span>
      {totalPages > 1 && (
        <div className="pagination-controls">
          <button
            type="button"
            className="page-btn"
            disabled={page <= 1}
            onClick={() => onPage(page - 1)}
            aria-label="上一页"
          >
            <ChevronLeft size={16} />
          </button>
          {pageNumbers(page, totalPages).map((item, index) =>
            item === 'ellipsis' ? (
              <span key={`gap-${index}`} className="page-ellipsis">
                …
              </span>
            ) : (
              <button
                key={item}
                type="button"
                className={cx('page-btn', item === page && 'is-active')}
                aria-current={item === page ? 'page' : undefined}
                onClick={() => onPage(item)}
              >
                {item}
              </button>
            ),
          )}
          <button
            type="button"
            className="page-btn"
            disabled={page >= totalPages}
            onClick={() => onPage(page + 1)}
            aria-label="下一页"
          >
            <ChevronRight size={16} />
          </button>
        </div>
      )}
    </div>
  );
}

let scrollLocks = 0;

function useOverlay(open: boolean, onClose: () => void, locked = false) {
  useEffect(() => {
    if (!open) return;
    const previousOverflow = document.body.style.overflow;
    scrollLocks += 1;
    document.body.style.overflow = 'hidden';
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !locked) {
        event.stopPropagation();
        onClose();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      scrollLocks = Math.max(0, scrollLocks - 1);
      if (scrollLocks === 0) document.body.style.overflow = previousOverflow;
    };
  }, [open, onClose, locked]);
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  icon,
  children,
  footer,
  size = 'md',
  closeDisabled = false,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  size?: 'sm' | 'md' | 'lg';
  closeDisabled?: boolean;
}) {
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  const stableClose = useCallback(() => {
    if (!closeDisabled) onClose();
  }, [closeDisabled, onClose]);
  useOverlay(open, stableClose, closeDisabled);
  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => {
      const target = panelRef.current?.querySelector<HTMLElement>('[data-autofocus], input:not([type=hidden]), select, textarea, button');
      target?.focus({ preventScroll: true });
    }, 40);
    return () => window.clearTimeout(timer);
  }, [open]);
  if (!open) return null;
  return createPortal(
    <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) stableClose(); }}>
      <div ref={panelRef} className={cx('modal', `modal-${size}`)} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="modal-head">
          {icon && <span className="modal-icon">{icon}</span>}
          <div className="modal-head-copy">
            <h2 id={titleId}>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button type="button" className="modal-close" onClick={stableClose} disabled={closeDisabled} aria-label="关闭对话框">
            <X size={18} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  icon,
  children,
  footer,
  width = 460,
  headerExtra,
  variant = 'side',
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
  headerExtra?: ReactNode;
  variant?: 'side' | 'sheet';
}) {
  const titleId = useId();
  const panelRef = useRef<HTMLElement>(null);
  useOverlay(open, onClose);
  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => {
      panelRef.current?.querySelector<HTMLElement>('.drawer-close')?.focus({ preventScroll: true });
    }, 40);
    return () => window.clearTimeout(timer);
  }, [open]);
  if (!open) return null;
  const isSheet = variant === 'sheet';
  return createPortal(
    <div className={cx('drawer-backdrop', isSheet && 'is-sheet')} onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <aside
        ref={panelRef}
        className={cx('drawer', isSheet && 'is-sheet')}
        style={{ width: isSheet ? `min(${width}px, 100%)` : `min(${width}px, 100vw)` }}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="drawer-head">
          {icon && <span className="drawer-icon">{icon}</span>}
          <div className="drawer-head-copy">
            <h2 id={titleId}>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button type="button" className="drawer-close" onClick={onClose} aria-label="关闭侧栏">
            <X size={18} />
          </button>
        </div>
        {headerExtra && <div className="drawer-extra">{headerExtra}</div>}
        <div className="drawer-body">{children}</div>
        {footer && <div className="drawer-footer">{footer}</div>}
      </aside>
    </div>,
    document.body,
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = '确认',
  cancelLabel = '取消',
  tone = 'danger',
  busy = false,
  onConfirm,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  description?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: 'danger' | 'primary';
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
  children?: ReactNode;
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      size="sm"
      closeDisabled={busy}
      icon={tone === 'danger' ? <AlertTriangle size={19} /> : <Info size={19} />}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
            {cancelLabel}
          </button>
          <button
            type="button"
            className={cx('btn', tone === 'danger' ? 'btn-danger' : 'btn-primary')}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy && <Spinner size={15} />}
            {confirmLabel}
          </button>
        </>
      }
    >
      {description && <p className="confirm-description">{description}</p>}
      {children}
    </Modal>
  );
}
