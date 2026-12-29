package shellrules

import "testing"

// An edit of .env in place is no parser, wherever -i stands among the options
// of sed; the same program writing another file is.
func TestHandRolledDotenvInPlaceEdit(t *testing.T) {
	shellWanted(t, "hand-rolled-dotenv-parser", "env.sh", `#!/bin/bash
sed -i '/^#/d' .env
sed -E -i '/^#/d' .env
sed -E -e '/^#/d' -i.bak .env
sed -Ei '/^#/d' .env
sed --in-place=.bak '/^#/d' .env
sudo sed -E -i '/^#/d' .env
if ! sed -E -i '/^#/d' .env; then
	exit 1
fi
(cd app && sed -E -i '/^#/d' .env)
sed -E '/^#/d' .env > .env.clean # want
sed -e '/^#/d' -e 's/-i //' .env > .env.clean # want
if ! sed -E '/^#/d' .env > .env.clean; then # want
	exit 1
fi
`)
}
