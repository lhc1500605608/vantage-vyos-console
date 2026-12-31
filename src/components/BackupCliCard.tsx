import { HardDrive, Terminal } from 'lucide-react';
import { Badge } from './ui';

const RUN_COMMAND = 'vantage-ctl backup run --output-dir /config/vantage/backups --keep 14 --prune --passphrase-file /root/vantage-backup.pass';
const LIST_COMMAND = 'vantage-ctl backup list --output-dir /config/vantage/backups';
const VERIFY_ALL_COMMAND = 'vantage-ctl backup verify-all --output-dir /config/vantage/backups --passphrase-file /root/vantage-backup.pass';
const PRUNE_COMMAND = 'vantage-ctl backup prune --output-dir /config/vantage/backups --keep 14';
const IMPORT_COMMAND = 'vantage-ctl backup import /config/vantage/backups/vantage-backup-YYYYMMDDTHHMMSSZ-xxxxxxxxxxxx.tar.gz --yes --passphrase-file /root/vantage-backup.pass';

/**
 * Admin-only operations reference for the encrypted backup CLI (B1 + B2).
 * Static text only: never calls an API, executes commands or handles passphrases or backup contents.
 * `compact` trims the run step when the Web backup manager above already covers creation and retention.
 */
export function BackupCliCard({ compact = false }: { compact?: boolean }) {
  return (
    <section className="card backup-cli-card" aria-label="加密备份（CLI）">
      <div className="card-head">
        <div>
          <div className="card-title"><HardDrive size={16} />{compact ? '加密备份（CLI 参考）' : '加密备份（CLI）'}</div>
        </div>
        <Badge tone="neutral"><Terminal size={12} /> 主机终端</Badge>
      </div>

      <div className="card-body backup-cli-body">
        <div className="backup-cli-grid">
          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">1</span>准备口令文件（root 0600）</h5>
            <pre className="backup-cli-code"><code>{`umask 077
openssl rand -base64 32 > /root/vantage-backup.pass
chmod 600 /root/vantage-backup.pass`}</code></pre>
          </div>

          {!compact && (
            <div className="backup-cli-step">
              <h5><span className="backup-cli-num">2</span>创建并保留最近 14 份</h5>
              <pre className="backup-cli-code"><code>{RUN_COMMAND}</code></pre>
            </div>
          )}

          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">{compact ? '2' : '3'}</span>列出与全量校验</h5>
            <pre className="backup-cli-code"><code>{`${LIST_COMMAND}
${VERIFY_ALL_COMMAND}`}</code></pre>
          </div>

          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">{compact ? '3' : '4'}</span>独立清理旧备份</h5>
            <pre className="backup-cli-code"><code>{PRUNE_COMMAND}</code></pre>
          </div>

          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">{compact ? '4' : '5'}</span>紧急导入 / 恢复</h5>
            <pre className="backup-cli-code"><code>{IMPORT_COMMAND}</code></pre>
          </div>
        </div>
      </div>
    </section>
  );
}
