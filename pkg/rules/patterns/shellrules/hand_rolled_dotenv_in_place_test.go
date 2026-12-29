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
case "$mode" in edit) sed -i '/^#/d' .env ;; esac
case "$mode" in
	edit) sed -E -i '/^#/d' .env ;;
	copy) sed -E '/^#/d' .env > .env.clean ;; # want
esac
sed -E '/^#/d' .env > .env.clean # want
(sed -E -i 's/a/b/' other; sed '/^#/d' .env > .env.clean) # want
(perl -pi -e 's/a/b/' other; sed '/^#/d' .env > .env.clean) # want
(sed -E -i '/^#/d' .env; sed 's/a/b/' other > copy)
sed -e '/^#/d' -e 's/-i //' .env > .env.clean # want
if ! sed -E '/^#/d' .env > .env.clean; then # want
	exit 1
fi
docker exec app sed -i '/^#/d' .env
ssh host "cd app && sed -E -i '/^#/d' .env"
sed -E -i "s|TOKEN|$(sed '/^#/d' .env | cut -d= -f2)|" deploy.yml # want
echo "example: sed -i '/^#/d' .env "
true # sed -i '/^#/d' .env
`)
	shellWanted(t, "hand-rolled-dotenv-parser", "Makefile", `all:
	@docker exec app sed -i '/^#/d' .env
	@case "$$mode" in edit) sed -i '/^#/d' .env ;; esac
	@sed '/^#/d' .env > .env.clean # want
`)
}
