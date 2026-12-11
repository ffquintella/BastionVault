#!/bin/sh
# Recipe shell for make: raise the open-file soft limit, then run the recipe.
#
# macOS defaults to `ulimit -n 256`. A parallel cargo build through sccache
# opens far more files than that and dies with "Too many open files (os error
# 24)". make cannot raise its own limit, but it can run every recipe (and so
# cargo, rustc and the sccache server they spawn) through this shell.
# Wired up by `SHELL` in make/10-platform.mk; override with BV_NOFILE=<n>.
want="${BV_NOFILE:-65536}"
cur=$(ulimit -n)
if [ "$cur" != "unlimited" ] && [ "$cur" -lt "$want" ]; then
	hard=$(ulimit -Hn)
	if [ "$hard" != "unlimited" ] && [ "$hard" -lt "$want" ]; then
		want="$hard"
	fi
	# Best effort: a refused raise must not fail the build, which still
	# works at the old limit for smaller targets.
	ulimit -n "$want" 2>/dev/null || :
fi
exec /bin/sh "$@"
