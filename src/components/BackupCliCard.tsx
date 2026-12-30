import { HardDrive, LockKeyhole, Terminal, TriangleAlert } from 'lucide-react';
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
          <div className="card-sub">
            {compact
              ? '离线导入恢复、命令行校验与定时任务参考，由 root 在主机终端执行'
              : '主机 root 备份、校验、WebDAV 上传与导入命令参考'}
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
                <code>run</code> 每次生成一个 <code>.tar.gz</code>，成功后按 <code>--keep</code> 清理旧备份（未带 <code>--prune</code> 不删除）。<code>--snapshot NAME</code> 选快照，<code>--state-dir DIR</code> 指定状态目录。配置 <code>VANTAGE_BACKUP_WEBDAV_URL/USERNAME/PASSWORD_FILE</code> 后同时通过 HTTPS 上传；上传失败保留本地归档并返回非零。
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
              <code>prune</code> 仅清理 manifest 中记录且校验通过的旧备份，保留最新 <code>--keep</code> 份，不删除其他文件或符号链接；manifest 缺失或损坏时拒绝执行。WebDAV 远端保留需手工管理（Vantage 不发送 DELETE）。
            </p>
          </div>

          <div className="backup-cli-step">
            <h5><span className="backup-cli-num">{compact ? '4' : '5'}</span>紧急导入 / 恢复（仅路由配置）</h5>
            <pre className="backup-cli-code"><code>{IMPORT_COMMAND}</code></pre>
            <p>
              停止 guardd 后以 root 执行 <code>backup restore</code> 或 <code>backup import</code>，支持 <code>.tar.gz</code> 和旧 <code>.vngbak</code>；紧急时运行 <code>vantage-ctl --direct</code>，在 <b>Snapshots</b> 按 <code>i</code> 导入。仅恢复路由配置，不含数据库或 <code>VANTAGE_DATA_KEY</code>。
            </p>
          </div>
        </div>

        <div className="backup-cli-notes">
          <p>
            <LockKeyhole size={13} aria-hidden="true" />
            <span>
              {compact ? (
                <>
                  <strong>说明：</strong>上方可立即备份、校验和下载；本参考供 root 排障、定时任务和紧急导入。口令与 WebDAV 凭据不进入浏览器。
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
            <span><strong>定时与恢复：</strong>可用 root 的 systemd timer 或 cron 定时执行 <code>backup run</code> 与 <code>verify-all</code>。恢复需先停止 guardd，再由 root 执行 <code>vantage-ctl backup restore FILE --yes --passphrase-file …</code>（或离线 TUI <code>--direct</code> 按 <code>i</code> 导入）；仅恢复路由配置，不包含 Vantage 数据库。详见 <code>docs/ENCRYPTED-BACKUP.md</code>。</span>
          </p>
        </div>
      </div>
    </section>
  );
}
