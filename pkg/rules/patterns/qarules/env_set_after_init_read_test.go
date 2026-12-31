package qarules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/rulestest"
	"github.com/stretchr/testify/assert"
)

func envInitFindings(t *testing.T, config, test string) []string {
	t.Helper()
	return rulestest.ProjectRulePlaces(t, NewEnvSetAfterInitReadRule(), map[string]string{
		"go.mod":              "module example.test/project\n\ngo 1.24\n",
		"upload/config.go":    "package upload\n\nimport \"os\"\n\n" + config,
		"upload/up_test.go":   "package upload\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n\t\"testing\"\n)\n\nvar _, _ = os.Args, exec.Command\n\n" + test,
		"upload/unrelated.go": "package upload\n\nfunc target() string { return \"\" }\n",
	})
}

const setsBucket = `func TestUpload(t *testing.T) {
	t.Setenv("UPLOAD_BUCKET", "test-bucket")
	target()
}
`

// The package variable took its value before the test set the environment.
func TestEnvSetAfterInitRead(t *testing.T) {
	for _, config := range []string{
		"var bucket = os.Getenv(\"UPLOAD_BUCKET\")\n",
		"var bucket, found = os.LookupEnv(\"UPLOAD_BUCKET\")\n",
		"const bucketKey = \"UPLOAD_BUCKET\"\n\nvar bucket = os.Getenv(bucketKey)\n",
		"var settings = struct{ bucket string }{bucket: os.Getenv(\"UPLOAD_BUCKET\")}\n",
		"var bucket string\n\nfunc init() { bucket = os.Getenv(\"UPLOAD_BUCKET\") }\n",
		"var bucket = envOr(\"UPLOAD_BUCKET\", \"main\")\n\nfunc envOr(key, value string) string {\n\tif v := os.Getenv(key); v != \"\" {\n\t\treturn v\n\t}\n\treturn value\n}\n",
	} {
		assert.Equal(t, []string{"upload/up_test.go:12"}, envInitFindings(t, config, setsBucket), config)
	}
	assert.Equal(t, []string{"upload/up_test.go:12"}, envInitFindings(t, "var bucket = os.Getenv(\"UPLOAD_BUCKET\")\n",
		"func TestMain(m *testing.M) {\n\tos.Setenv(\"UPLOAD_BUCKET\", \"test-bucket\")\n\tos.Exit(m.Run())\n}\n"))
	// The process wrapper of the package has methods named as those of testing.
	assert.Equal(t, []string{"upload/up_test.go:16"}, envInitFindings(t, "var bucket = os.Getenv(\"UPLOAD_BUCKET\")\n",
		"type cli struct{}\n\nfunc (cli) Run() { _ = exec.Command(\"upload\").Run() }\n\nfunc TestUpload(t *testing.T) {\n\tt.Run(\"set\", func(t *testing.T) { t.Setenv(\"UPLOAD_BUCKET\", \"b\"); target() })\n}\n"))
}

func TestEnvSetAfterInitRead_ReadLater(t *testing.T) {
	for _, config := range []string{
		"func bucket() string { return os.Getenv(\"UPLOAD_BUCKET\") }\n",
		"var bucket = func() string { return os.Getenv(\"UPLOAD_BUCKET\") }\n",
		"var bucket = os.Getenv(\"UPLOAD_BUCKET\")\n\nfunc reload() { bucket = os.Getenv(\"UPLOAD_BUCKET\") }\n",
		"var bucket = os.Getenv(\"UPLOAD_BUCKET\")\n\ntype config struct {\n\tBucket string `env:\"UPLOAD_BUCKET\"`\n}\n",
		"var region = os.Getenv(\"UPLOAD_REGION\")\n",
	} {
		assert.Empty(t, envInitFindings(t, config, setsBucket), config)
	}
	atInit := "var bucket = os.Getenv(\"UPLOAD_BUCKET\")\n"
	for _, test := range []string{
		"func TestUpload(t *testing.T) {\n\tt.Setenv(\"UPLOAD_BUCKET\", \"b\")\n\tbucket = os.Getenv(\"UPLOAD_BUCKET\")\n}\n",
		"func TestUpload(t *testing.T) {\n\tt.Setenv(\"UPLOAD_BUCKET\", \"b\")\n\t_ = exec.Command(\"upload\").Run()\n}\n",
		"func runUpload() { _ = exec.Command(\"upload\").Run() }\n\nfunc runTwice() { runUpload() }\n\nfunc TestUpload(t *testing.T) {\n\tt.Setenv(\"UPLOAD_BUCKET\", \"b\")\n\trunTwice()\n}\n",
		"type cli struct{}\n\nfunc (cli) run() { _ = exec.Command(\"upload\").Run() }\n\nfunc TestUpload(t *testing.T) {\n\tt.Setenv(\"UPLOAD_BUCKET\", \"b\")\n\tcli{}.run()\n}\n",
		"func TestUpload(t *testing.T) {\n\tif bucket != \"\" {\n\t\tt.Skip()\n\t}\n}\n",
	} {
		assert.Empty(t, envInitFindings(t, atInit, test), test)
	}
}
