import { Component, type ErrorInfo, type ReactNode } from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';

interface Props {
  children: ReactNode;
}

interface State {
  failed: boolean;
}

/** Keeps one malformed record or view from turning the entire console into a blank page. */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { failed: false };

  static getDerivedStateFromError(): State {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('[vantage] interface render error', error, info.componentStack);
  }

  render(): ReactNode {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="boot-screen" role="alert">
        <div className="boot-card">
          <span className="boot-mark"><ShieldAlert size={30} /></span>
          <h1>界面渲染遇到异常</h1>
          <p>控制台服务仍在运行，异常可能来自一条格式异常的数据。可以重新加载，或先前往系统与变更页面检查服务状态。</p>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', justifyContent: 'center' }}>
            <button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>
              <RefreshCw size={15} /> 重新加载
            </button>
            <a className="btn btn-secondary" href="/system">前往系统与变更</a>
          </div>
        </div>
      </div>
    );
  }
}
