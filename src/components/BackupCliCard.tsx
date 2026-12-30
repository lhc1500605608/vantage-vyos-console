import { HardDrive, LockKeyhole, Terminal, TriangleAlert } from 'lucide-react';
import { Badge } from './ui';

const RUN_COMMAND = 'vantage-ctl backup run --output-dir /config/vantage/backups --keep 14 --prune --passphrase-file /root/vantage-backup.pass';
const LIST_COMMAND = 'vantage-ctl backup list --output-dir /config/vantage/backups';
const VERIFY_ALL_COMMAND = 'vantage-ctl backup verify-all --output-dir /config/vantage/backups --passphrase-file /root/vantage-backup.pass';
const PRUNE_COMMAND = 'vantage-ctl backup prune --output-dir /config/vantage/backups --keep 14';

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
          <div className="card-sub">
            {compact
              ? '离线恢复、命令行校验与定时任务参考，由 root 在主机终端执行'
              : '在主机终端由 root 执行的加密备份、校验与保留命令参考'}
          </div>
        </div>
        <Badge tone="neutral"><Terminal size={12} /> 仅主机终端执行</Badge>
      </div>

      <div className="card-body backup-cli-body">
        <div className="backup-cli-grid">
          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">1</span>准备口令文件（root 0600）</h5>
            <pre className="backup-cli-code"><code>{`umask 077
openssl rand -base64 32 > /root/vantage-backup.pass
chmod 600 /root/vantage-backup.pass`}</code></pre>
            <p>
              口令请与备份分开保管。优先使用 <code>--passphrase-file</code>，也可用 <code>VANTAGE_BACKUP_PASSPHRASE</code> 或交互终端输入；不接受命令行明文口令。
            </p>
          </div>

          {!compact && (
            <div className="backup-cli-step">
              <h5><span className="backup-cli-num">2</span>创建并保留最近 14 份</h5>
              <pre className="backup-cli-code"><code>{RUN_COMMAND}</code></pre>
              <p>
                <code>run</code> 仅在本次创建成功后清理旧备份；不带 <code>--prune</code> 时不会删除文件。可用 <code>--snapshot NAME</code> 指定快照、<code>--state-dir DIR</code> 指定状态目录（默认 <code>/config/vantage/guardd</code>）。
              </p>
            </div>
          )}

          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">{compact ? '2' : '3'}</span>列出与全量校验</h5>
            <pre className="backup-cli-code"><code>{`${LIST_COMMAND}
${VERIFY_ALL_COMMAND}`}</code></pre>
            <p>
              <code>list</code> 不需要口令，仅读取备份元数据；<code>verify-all</code> 在内存中校验，不写文件或修改配置。退出码：<code>0</code> 至少 1 份且全部通过；<code>1</code> 有失败、无备份或操作错误；<code>2</code> 用法错误或口令无效。
            </p>
          </div>

          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">{compact ? '3' : '4'}</span>独立清理旧备份</h5>
            <pre className="backup-cli-code"><code>{PRUNE_COMMAND}</code></pre>
            <p>
              <code>prune</code> 仅清理 manifest 中记录且校验通过的旧备份，保留最新 <code>--keep</code> 份，不删除其他文件或符号链接；manifest 缺失或损坏时拒绝执行。
            </p>
          </div>
        </div>

        <div className="backup-cli-notes">
          <p>
            <LockKeyhole size={13} aria-hidden="true" />
            <span>
              {compact ? (
                <>
                  <strong>说明：</strong>上方“加密备份管理”可触发备份、校验并下载密文；本参考供 root 终端排障、离线校验与定时任务使用。控制台不接收或保存口令、密钥，不提供恢复、删除或清理操作。
                </>
              ) : (
                <>
                  <strong>说明：</strong>本卡片仅为操作说明，控制台不执行备份、校验、清理或恢复命令，也不读取或保存口令、密钥与备份内容。
                </>
              )}
            </span>
          </p>
          <p>
            <TriangleAlert size={13} aria-hidden="true" />
            <span><strong>定时与恢复：</strong>可用 root 的 systemd timer 或 cron 定时执行 <code>backup run</code> 与 <code>verify-all</code>。恢复需先停止 guardd，再由 root 执行 <code>vantage-ctl backup restore FILE --yes --passphrase-file …</code>；详见 <code>docs/ENCRYPTED-BACKUP.md</code>。</span>
          </p>
        </div>
      </div>
    </section>
  );
}
