package apps

import "vantage/internal/containers"

// Examples returns the three built-in safe Compose templates. Ports bind
// 127.0.0.1 only; Redis and PostgreSQL samples carry placeholder passwords that
// deployment rejects until changed.
func Examples() []containers.ComposeExample {
	return []containers.ComposeExample{
		{
			ID:          "n8n-postgres",
			Title:       "n8n + PostgreSQL 自动化栈",
			Description: "演示多服务依赖、私有数据库网络、命名卷与健康检查。端口默认仅绑定 127.0.0.1；部署前必须将示例占位密码 change-this-database-password 修改为强密码。",
			Tags:        []string{"多服务", "数据库", "自动化"},
			ComposeYAML: `services:
  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: n8n
      POSTGRES_PASSWORD: change-this-database-password
      POSTGRES_DB: n8n
      TZ: Asia/Shanghai
    volumes:
      - postgres_data:/var/lib/postgresql/data
    networks:
      - automation
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U n8n -d n8n"]
      interval: 10s
      timeout: 5s
      retries: 5
      start_period: 15s

  n8n:
    image: docker.n8n.io/n8nio/n8n:latest
    restart: unless-stopped
    depends_on:
      - postgres
    ports:
      - "127.0.0.1:5678:5678"
    environment:
      DB_TYPE: postgresdb
      DB_POSTGRESDB_HOST: postgres
      DB_POSTGRESDB_PORT: 5432
      DB_POSTGRESDB_DATABASE: n8n
      DB_POSTGRESDB_USER: n8n
      DB_POSTGRESDB_PASSWORD: change-this-database-password
      TZ: Asia/Shanghai
    volumes:
      - n8n_data:/home/node/.n8n
    networks:
      - automation

networks:
  automation: {}

volumes:
  n8n_data: {}
  postgres_data: {}
`,
		},
		{
			ID:          "redis-stack",
			Title:       "Redis Stack 缓存与可视化",
			Description: "带持久化与密码认证的 Redis 缓存，附带 RedisInsight 可视化界面与真实健康检查示例。端口默认仅绑定 127.0.0.1；部署前必须将 REDIS_ARGS 中的示例占位密码 change-this-redis-password 修改为强密码。",
			Tags:        []string{"缓存", "健康检查", "单服务"},
			ComposeYAML: `services:
  redis:
    image: redis/redis-stack-server:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:6379:6379"
      - "127.0.0.1:8001:8001"
    environment:
      REDIS_ARGS: --appendonly yes --requirepass change-this-redis-password
      TZ: Asia/Shanghai
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 15s
      timeout: 3s
      retries: 3

volumes:
  redis_data: {}
`,
		},
		{
			ID:          "uptime-kuma-compose",
			Title:       "Uptime Kuma 可用性监控",
			Description: "最小的生产式 Compose：固定重启策略、仅绑定 127.0.0.1 的端口映射、持久化数据卷与容器名称标签。",
			Tags:        []string{"监控", "单服务", "入门"},
			ComposeYAML: `services:
  uptime-kuma:
    image: louislam/uptime-kuma:1
    restart: unless-stopped
    ports:
      - "127.0.0.1:3001:3001"
    environment:
      TZ: Asia/Shanghai
    volumes:
      - uptime_data:/app/data
    labels:
      app.example/component: monitoring

volumes:
  uptime_data: {}
`,
		},
	}
}
