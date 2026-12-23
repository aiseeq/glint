package crossrules

import (
	"testing"

	"github.com/aiseeq/glint/pkg/rules/patterns/gorules"
	"github.com/aiseeq/glint/pkg/rules/patterns/internal/patterntest"
)

func TestHardcodedABISelectorRule(t *testing.T) {
	patterntest.RunLineRuleCases(t, gorules.NewHardcodedABISelectorRule(), []patterntest.LineRuleCase{
		{Name: "selector that does not match its signature", Filename: "web/static/pool.js",
			Code: "const stakeSignature = '0x07836a45'; // stake(uint256) - from ABI\n", Want: []int{1}},
		{Name: "selector matching its signature", Filename: "web/static/pool.js",
			Code: "const stakeSignature = '0xa694fc3a'; // stake(uint256)\n", Want: nil},
		{Name: "signature on the line above", Filename: "web/src/pool.ts",
			Code: "// unstake(uint256)\nconst unstakeSelector = '0xbcf68c9a'\n", Want: []int{2}},
		{Name: "signature as the key of a map", Filename: "web/src/pool.ts",
			Code: "const selectors = {\n  'stake(uint256)': '0x07836a45',\n}\n", Want: []int{2}},
		{Name: "selector of another party's contract kept as observed data", Filename: "web/src/classify.ts",
			Code: "const claimRewardsSelector = '0x12345678'\n", Want: nil},
		{Name: "uint without its size", Filename: "web/src/pool.ts",
			Code: "const stakeSelector = '0xa694fc3a' // stake(uint)\n", Want: nil},
		{Name: "error code compared, not a selector", Filename: "web/src/pool.ts",
			Code: "if (error.message.includes('0xfb8f41b2')) { retry() }\n", Want: nil},
		{Name: "value of another kind", Filename: "web/src/theme.ts",
			Code: "const overlayColor = '0xff00ff00'\nconst txHash = '0x12345678'\n", Want: nil},
		{Name: "commented-out code", Filename: "web/src/pool.ts",
			Code: "// const stakeSelector = '0x07836a45' // stake(uint256)\n", Want: nil},
		{Name: "test file", Filename: "web/src/pool.test.ts",
			Code: "const stakeSelector = '0x07836a45' // stake(uint256)\n", Want: nil},
		{Name: "Go constant that does not match", Filename: "chain/pool.go",
			Code: "package chain\n\nconst claimSelector = \"0xdeadbeef\" // claim(uint256)\n", Want: []int{3}},
		{Name: "Go selector matching its signature", Filename: "chain/token.go",
			Code: "package chain\n\nfunc f() {\n\ttransferSig := \"0xa9059cbb\" // transfer(address,uint256)\n\t_ = transferSig\n}\n", Want: nil},
	})
}
