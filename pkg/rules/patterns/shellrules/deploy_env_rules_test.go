package shellrules

import (
	"strings"
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
	"github.com/stretchr/testify/assert"
)

const deployEnvConfig = `package config

import "os"

type Config struct {
	DBHost, RPCProvider, ExplorerToken, Admins, Writes, Debug, Region string
}

func Load() Config {
	return Config{
		DBHost:        os.Getenv("APP_DB_HOST"),
		RPCProvider:   os.Getenv("CHAIN_RPC_PROVIDER"),
		ExplorerToken: os.Getenv("EXPLORER_TOKEN"),
		Admins:        os.Getenv("ADMIN_EMAILS"),
		Writes:        os.Getenv("SERVICE_CLIENT_WRITES"),
		Debug:         os.Getenv("APP_DEBUG"),
		Region:        envOr("APP_REGION", "eu"),
	}
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
`

const deployEnvExample = `APP_DB_HOST=127.0.0.1
CHAIN_RPC_PROVIDER=fast        # fast (recommended) or public
EXPLORER_TOKEN=                # read-only explorer token
ADMIN_EMAILS=                  # REQUIRED - exact emails, comma-separated
APP_DEBUG=                     # optional, true prints request bodies
APP_REGION=eu
`

const deployEnvBootstrap = `#!/bin/bash
set -euo pipefail
cat > "$ROOT/shared/.env" << ENVEOF
APP_DB_HOST=127.0.0.1
ADMIN_EMAILS=
SERVICE_CLIENTS=
SERVICE_CLIENT_PORTFOLIOS=
ENVEOF
`

// A key the code reads that the deploy never writes is missing on the
// server: the integration it configures silently stays off there.
func TestEnvKeyMissingFromDeployEnv(t *testing.T) {
	assert.Equal(t, []string{"deploy.mk:5", "deploy.mk:5", "deploy.mk:5", "deploy.mk:5"},
		patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
			"internal/config/config.go": deployEnvConfig,
			".env.example":              deployEnvExample,
			"deploy/bootstrap.sh":       deployEnvBootstrap,
			// CHAIN_RPC_PROVIDER and EXPLORER_TOKEN are in the example and
			// nowhere on the server; ADMIN_EMAILS is required and the
			// template leaves it empty; SERVICE_CLIENT_WRITES is missing
			// next to the SERVICE_CLIENT_ keys the deploy carries.
			"deploy.mk": `deploy:
  deploy_env=$$(mktemp); \
  trap 'rm -f "$$deploy_env"' EXIT; \
  if [ -z "$${ANON_KEY:-}" ]; then exit 1; fi; \
  printf "ANON_KEY=%s\nSERVICE_CLIENTS=%s\nSERVICE_CLIENT_PORTFOLIOS=%s\n" "$$ANON_KEY" "$$SERVICE_CLIENTS" "$$SERVICE_CLIENT_PORTFOLIOS" > "$$deploy_env"; \
  scp -q "$$deploy_env" $$VPS:/tmp/deploy-env
`,
		}))
}

// The deploy writes every key the code needs; an optional key, a key with
// a default in the code, and a key only tests read are not needed.
func TestEnvKeyMissingFromDeployEnvComplete(t *testing.T) {
	assert.Empty(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": deployEnvConfig,
		"internal/config/config_test.go": `package config

import "os"

func audit() string { return os.Getenv("APP_AUDIT_TOKEN") }
`,
		".env.example":        deployEnvExample + "APP_AUDIT_TOKEN=\n",
		"deploy/bootstrap.sh": deployEnvBootstrap,
		"deploy.mk": `deploy:
  printf "ANON_KEY=%s\nSERVICE_CLIENTS=%s\nSERVICE_CLIENT_PORTFOLIOS=%s\nSERVICE_CLIENT_WRITES=%s\nCHAIN_RPC_PROVIDER=%s\nEXPLORER_TOKEN=%s\nADMIN_EMAILS=%s\n" a b c d e f g > "$$deploy_env"
`,
	}))
	// A project whose deploy writes no env file manages it elsewhere.
	assert.Empty(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": deployEnvConfig,
		".env.example":              deployEnvExample,
		"deploy.mk": `deploy:
  scp .env.prod $$VPS:/srv/app/.env
`,
	}))
}

// Without a writer that carries keys, the template is filled by hand: a
// required key it leaves empty is the operator's to fill, while a key it
// does not list at all is one nobody fills.
func TestEnvKeyMissingFromDeployEnvTemplateOnly(t *testing.T) {
	assert.Equal(t, []string{"deploy/bootstrap.sh:3", "deploy/bootstrap.sh:3", "deploy/bootstrap.sh:3"},
		patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
			"internal/config/config.go": deployEnvConfig,
			".env.example":              deployEnvExample,
			"deploy/bootstrap.sh":       deployEnvBootstrap,
		}))
}

// A key that one env template needs is needed, whichever template is read last.
func TestEnvKeyMissingFromDeployEnvTwoTemplates(t *testing.T) {
	files := map[string]string{
		"internal/config/config.go": `package config

import "os"

func Load() (string, string, string) {
	return os.Getenv("MAIL_HOST"), os.Getenv("PAYMENT_KEY"), os.Getenv("TRACE_URL")
}
`,
		"deploy.mk": "deploy:\n  printf \"ANON_KEY=%s\\n\" a > \"$$deploy_env\"\n",
	}
	needsMail := "MAIL_HOST=\n\nPAYMENT_KEY= # optional\n\nTRACE_URL= # optional\n"
	needsPayment := "PAYMENT_KEY=\n\nMAIL_HOST= # optional\n\nTRACE_URL= # optional\n"
	files[".env.example"] = needsMail
	assert.Len(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", files), 1)
	files[".env.production.example"] = needsPayment
	assert.Len(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", files), 2)
}

func TestEnvFileNameExcludesSecretmaskTemplates(t *testing.T) {
	for name, want := range map[string]bool{
		".env": true, "backend.env": true, ".env.production": true,
		".env.dist": false, ".env.production.example": false, "credentials.json.example": false,
		"backend.env.sample": false,
	} {
		assert.Equal(t, want, envFileName(name), name)
	}
}

// A deploy that pipes the local env file, or the names of its keys, over ssh
// into a command on the server's env file checks or copies every key: a
// missing key stops the rollout, so the template it fills by hand at
// bootstrap needs no key of its own.
func TestEnvKeyMissingFromDeployEnvServerKeysChecked(t *testing.T) {
	for name, deploy := range map[string]string{
		"names checked": `#!/bin/bash
bash scripts/env-keys.sh names .env |
    ssh "$USER@$HOST" "cd /opt/app/shared && bash env-keys.sh check .env; rc=\$?; rm -f env-keys.sh; exit \$rc" || exit 1
`,
		"file copied": `#!/bin/bash
cat .env.production | ssh "$HOST" 'cat > /opt/app/shared/.env'
`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
				"internal/config/config.go": deployEnvConfig,
				".env.example":              deployEnvExample,
				"deploy/bootstrap.sh":       deployEnvBootstrap,
				"deploy/deploy.sh":          deploy,
			}))
		})
	}
	// Another file piped to the server checks no key.
	assert.Len(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": deployEnvConfig,
		".env.example":              deployEnvExample,
		"deploy/bootstrap.sh":       deployEnvBootstrap,
		"deploy/deploy.sh":          "#!/bin/bash\ncat VERSION | ssh \"$HOST\" 'cat > /opt/app/shared/VERSION'\n",
	}), 3)
}

// A setup script that writes the env file of another program on the server
// (a database console with its own /etc/<tool>/<tool>.env) writes no key the
// code reads, the template lists or that sits next to one: it is no writer of
// the application's env, and a deploy that writes none manages it elsewhere.
func TestEnvKeyMissingFromDeployEnvOtherProgramEnvFile(t *testing.T) {
	assert.Empty(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": deployEnvConfig,
		".env.example":              deployEnvExample,
		"deploy/console/setup.sh": `#!/bin/bash
set -euo pipefail
ENV_FILE=/etc/dbconsole/dbconsole.env
if [ ! -s "$ENV_FILE" ]; then
    printf 'DBCONSOLE_DATABASE_URL=postgres://%s:%s@/%s\n' "$role" "$pass" "$db" > "$ENV_FILE"
fi
`,
	}))
	// The application's own env file under /etc carries its keys: still a
	// writer, and the keys it lacks are missing.
	assert.Equal(t, []string{"deploy/setup.sh:3", "deploy/setup.sh:3", "deploy/setup.sh:3"},
		patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
			"internal/config/config.go": deployEnvConfig,
			".env.example":              deployEnvExample,
			"deploy/setup.sh": `#!/bin/bash
ENV_FILE=/etc/app/app.env
printf 'APP_DB_HOST=%s\n' "$host" > "$ENV_FILE"
`,
		}))
}

// Docker runs the health check inside the container with its environment:
// a port the image declares as configurable but the check spells as a
// literal makes the container unhealthy when the port is changed.
func TestDockerfileHealthcheckLiteralPort(t *testing.T) {
	assert.Equal(t, []string{"deploy/Dockerfile:6"}, patterntest.DeployFindings(t, "dockerfile-healthcheck-literal-port", map[string]string{
		"deploy/Dockerfile": `FROM alpine:3.20
ENV SERVER_HOST=0.0.0.0
ENV SERVER_PORT=8080

HEALTHCHECK --interval=30s --timeout=10s \
    CMD curl -f http://localhost:8080/api/health || exit 1
EXPOSE 8080
`,
	}))
	// The check reads the variable, checks another port, or the image
	// declares no port at all.
	assert.Empty(t, patterntest.DeployFindings(t, "dockerfile-healthcheck-literal-port", map[string]string{
		"Dockerfile": `FROM alpine:3.20
ENV SERVER_PORT=8080
HEALTHCHECK CMD curl -f "http://localhost:${SERVER_PORT}/api/health" || exit 1
`,
		"Dockerfile.metrics": `FROM alpine:3.20
ARG APP_PORT=8080
HEALTHCHECK CMD wget -qO- http://127.0.0.1:9100/metrics || exit 1
`,
		"Dockerfile.plain": `FROM alpine:3.20
HEALTHCHECK CMD curl -f http://localhost:8080/health || exit 1
`,
	}))
}

const hostNetworkNginx = `server {
    listen 443 ssl;
    location / {
        proxy_pass http://127.0.0.1:8081;
    }
}
`

// With host networking a service bound to 0.0.0.0 listens on every
// interface of the host, past the reverse proxy that fronts it.
func TestHostNetworkServiceBindsAllInterfaces(t *testing.T) {
	assert.Equal(t, []string{"deploy/bootstrap.sh:9", "deploy/compose/docker-compose.blue.yml:7"},
		patterntest.DeployFindings(t, "host-network-service-binds-all-interfaces", map[string]string{
			"deploy/nginx/site.conf": hostNetworkNginx,
			"deploy/compose/docker-compose.blue.yml": `services:
  app:
    image: app:latest
    container_name: app-blue
    network_mode: host
    environment:
      - SERVER_HOST=0.0.0.0
      - SERVER_PORT=8081
    env_file:
      - ../shared/.env
`,
			"deploy/bootstrap.sh": `#!/bin/bash
set -euo pipefail
cat > "$ROOT/green/docker-compose.yml" << EOF
services:
  app:
    image: app:$TAG
    network_mode: "host"
    environment:
      LISTEN_ADDR: ":8082"
EOF
`,
		}))
	// A service on the bridge network must bind 0.0.0.0 to be reached
	// through its published port; a host-network service on loopback, or a
	// host without a local reverse proxy, is not the case.
	assert.Empty(t, patterntest.DeployFindings(t, "host-network-service-binds-all-interfaces", map[string]string{
		"deploy/nginx/site.conf": hostNetworkNginx,
		"docker-compose.yml": `services:
  api:
    image: api
    ports:
      - "127.0.0.1:8081:8081"
    environment:
      - SERVER_HOST=0.0.0.0
  worker:
    image: worker
    network_mode: host
    environment:
      - SERVER_HOST=127.0.0.1
`,
	}))
	assert.Empty(t, patterntest.DeployFindings(t, "host-network-service-binds-all-interfaces", map[string]string{
		"compose.yaml": `services:
  edge:
    image: edge
    network_mode: host
    environment:
      - SERVER_HOST=0.0.0.0
`,
	}))
}

// A read handed to a fallback helper with a literal has a default in the
// code; a read formatted into a string does not.
func TestEnvKeyMissingFromDeployEnvFallbackHelper(t *testing.T) {
	assert.Equal(t, []string{"deploy.mk:2"}, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": `package config

import (
	"cmp"
	"fmt"
	"os"
)

func endpoints() []string {
	return []string{
		firstNonEmpty(os.Getenv("GRAPH_ENDPOINT"), "https://graph.example.com"),
		cmp.Or(os.Getenv("RPC_ENDPOINT"), "https://rpc.example.com"),
		fmt.Sprintf("https://%s/api", os.Getenv("API_HOST")),
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
`,
		".env.example": "GRAPH_ENDPOINT=https://graph.example.com\nRPC_ENDPOINT=\nAPI_HOST=\n",
		"deploy.mk": `deploy:
  printf "ANON_KEY=%s\n" "$$ANON_KEY" > "$$deploy_env"
`,
	}))
}

// The env template's word on a key outweighs its siblings: a key it calls
// conditional stays unreported next to the written provider key.
func TestEnvKeyMissingFromDeployEnvConditionalSibling(t *testing.T) {
	assert.Empty(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": `package config

import "os"

func rpc() (string, string) { return os.Getenv("CHAIN_RPC_PROVIDER"), os.Getenv("CHAIN_RPC_URL") }
`,
		".env.example": "CHAIN_RPC_PROVIDER=fast\nCHAIN_RPC_URL=      # Required only for CHAIN_RPC_PROVIDER=custom\n",
		"deploy.mk": `deploy:
  printf "CHAIN_RPC_PROVIDER=%s\n" "$$CHAIN_RPC_PROVIDER" > "$$deploy_env"
`,
	}))
}

// A flag compared with a literal and a value used only when set may stay
// empty; a value checked for emptiness to fail is needed.
func TestEnvKeyMissingFromDeployEnvGuardedRead(t *testing.T) {
	assert.Equal(t, []string{"deploy.mk:2"}, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": `package config

import (
	"errors"
	"os"
	"time"
)

func load() (time.Duration, bool, string, error) {
	interval := time.Hour
	if v := os.Getenv("SYNC_INTERVAL"); v != "" {
		interval, _ = time.ParseDuration(v)
	}
	region := "eu"
	if v := os.Getenv("APP_REGION"); v == "" {
		v = region
	}
	enabled := os.Getenv("ALERTS_ENABLED") == "true"
	if v := os.Getenv("SIGNING_KEY"); v == "" {
		return 0, false, "", errors.New("SIGNING_KEY is required")
	}
	return interval, enabled, region, nil
}
`,
		".env.example": "SYNC_INTERVAL=1h\nAPP_REGION=eu\nALERTS_ENABLED=false\nSIGNING_KEY=\n",
		"deploy.mk": `deploy:
  printf "ANON_KEY=%s\n" "$$ANON_KEY" > "$$deploy_env"
`,
	}))
}

// The shapes of a real deploy: the env file generated into a temp file and
// copied over, a secrets loader listing its keys in an array and writing
// them to secrets.env, a test helper package reading its own key, a block
// comment that calls the whole block optional, and a feature switched off
// in the example.
func TestEnvKeyMissingFromDeployEnvDeployShapes(t *testing.T) {
	assert.Equal(t, []string{"scripts/deploy-lib.sh:4"}, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": `package config

import "os"

func Load() []string {
	return []string{
		os.Getenv("SERVER_HOST"), os.Getenv("DB_DSN"), os.Getenv("RATES_API_KEY"),
		os.Getenv("BANK_API_URL"), os.Getenv("BANK_API_TOKEN"), os.Getenv("BANK_ACCOUNT"),
		os.Getenv("PAYOUT_BASE_URL"), os.Getenv("PAYOUT_USERNAME"), os.Getenv("REPORTS_URL"),
	}
}
`,
		"internal/testdb/testdb.go": `package testdb

import (
	"os"
	"testing"
)

func DSN(t *testing.T) string { return os.Getenv("TEST_DB_DSN") }
`,
		".env.example": `SERVER_HOST=127.0.0.1:8080
DB_DSN=
# Local/CI tests only.
TEST_DB_DSN=postgres://test@127.0.0.1/test
RATES_API_KEY=

# Bank payouts.
# All empty = off; partially set = startup fails.
BANK_API_URL=
BANK_API_TOKEN=
BANK_ACCOUNT=

PAYOUT_ENABLED=false
PAYOUT_BASE_URL=https://staging.payout.example
PAYOUT_USERNAME=
REPORTS_URL=
`,
		"scripts/deploy-lib.sh": `#!/bin/bash
generate_env() {
    env_tmp=$(mktemp)
    cat > "$env_tmp" <<EOF
SERVER_HOST=127.0.0.1:8080
DB_DSN=postgres://${DB_USER}:${DB_PASS}@127.0.0.1/${DB_NAME}
EOF
    scp "$env_tmp" "$HOST:/tmp/app-env"
}
`,
		"scripts/secrets-loader.sh": `#!/bin/bash
LOADER_ENV_FIELDS=(
    RATES_API_KEY
    BANK_API_TOKEN
)
python3 - <<'PY'
lines.append(("DB_DSN", dsn))
env_path = os.path.join(runtime, "secrets.env")
PY
`,
	}))
}

// A test of the deploy writes its fixtures into a temporary directory, not
// into the server's env file; a deploy that copies the whole local env file
// to the server carries every key in it.
func TestEnvKeyMissingFromDeployEnvTestFixtureAndCopiedFile(t *testing.T) {
	config := `package main

import "os"

func main() { println(os.Getenv("MAIL_SMTP_HOST"), os.Getenv("ANALYTICS_API_KEY")) }
`
	example := "MAIL_SMTP_HOST=smtp.example.com\nANALYTICS_API_KEY=\n"
	fixture := `#!/usr/bin/env bash
set -euo pipefail
WORK=$(mktemp -d)
echo "IMAGE_TAG=1.2.3" > "$WORK/blue/.env"
`
	assert.Empty(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"cmd/app/main.go":       config,
		".env.example":          example,
		"deploy/deploy_test.sh": fixture,
		"tests/deploy/slots.sh": fixture,
		"deploy/deploy.sh":      "#!/usr/bin/env bash\nscp .env \"$HOST:/opt/app/shared/.env.new\"\n",
	}))
	// The whole env file copied next to a template the deploy fills: the
	// copy carries the keys the template lacks.
	assert.Empty(t, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"cmd/app/main.go": config,
		".env.example":    example,
		"deploy/deploy.sh": `#!/usr/bin/env bash
printf "IMAGE_TAG=%s\n" "$TAG" > "$ENV_FILE"
rsync -a .env.production "$HOST:/opt/app/shared/.env.new"
`,
	}))
	// Without the copy the template's deploy is the one that misses them.
	assert.Equal(t, []string{"deploy/deploy.sh:2", "deploy/deploy.sh:2"}, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"cmd/app/main.go":  config,
		".env.example":     example,
		"deploy/deploy.sh": "#!/usr/bin/env bash\nprintf \"IMAGE_TAG=%s\\n\" \"$TAG\" > \"$ENV_FILE\"\n",
	}))
}

// The comment opening a block of keys speaks for every key of the block,
// also when each key has a comment of its own; a feature switch names the
// feature in the plural (ALERTS_ENABLED) and its keys in the singular
// (ALERT_FROM).
func TestEnvKeyMissingFromDeployEnvGroupComment(t *testing.T) {
	assert.Equal(t, []string{"scripts/deploy-lib.sh:4", "scripts/deploy-lib.sh:4"}, patterntest.DeployFindings(t, "env-key-missing-from-deploy-env", map[string]string{
		"internal/config/config.go": `package config

import "os"

func Load() []string {
	return []string{
		os.Getenv("SERVER_HOST"),
		os.Getenv("FEED_URL"), os.Getenv("FEED_TOKEN"), os.Getenv("FEED_ACCOUNT"),
		os.Getenv("NOTIFY_URL"), os.Getenv("NOTIFY_TOKEN"),
		os.Getenv("ALERT_SMTP_USER"), os.Getenv("ALERT_FROM"),
	}
}
`,
		".env.example": `SERVER_HOST=127.0.0.1:8080

# Feed import. All empty = off; partially set = startup fails.
# URL of the feed.
FEED_URL=
# Token of the feed.
FEED_TOKEN=
# Account of the feed.
FEED_ACCOUNT=

# Notification service.
# URL of the service.
NOTIFY_URL=
# Token of the service.
NOTIFY_TOKEN=

# Mail alerts.
ALERTS_ENABLED=false

# SMTP of the alerts.
# User of the SMTP server.
ALERT_SMTP_USER=
# Sender address.
ALERT_FROM=
`,
		"scripts/deploy-lib.sh": `#!/bin/bash
generate_env() {
    env_tmp=$(mktemp)
    cat > "$env_tmp" <<EOF
SERVER_HOST=127.0.0.1:8080
EOF
    scp "$env_tmp" "$HOST:/tmp/app-env"
}
`,
	}))
}

// The last lines of the comment opening a block may be the first key's own:
// a REQUIRED there does not spread to the keys below it.
func TestReadEnvExampleGroupRequiredStaysWithFirstKey(t *testing.T) {
	keys := map[string]envExampleKey{}
	readEnvExample(strings.Split(`# === Data providers ===
# REQUIRED [prod] - the main source
MAIN_KEY=
# Fallback source of balances
FALLBACK_KEY=
# Tron
TRON_KEY=
`, "\n"), keys)
	assert.Equal(t, envExampleKey{required: true}, keys["MAIN_KEY"])
	assert.Equal(t, envExampleKey{}, keys["FALLBACK_KEY"])
	assert.Equal(t, envExampleKey{}, keys["TRON_KEY"])
}
