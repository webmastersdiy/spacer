# The common start of the commands in ../bin. They read this file with "."
# after setting $here to their directory.

# What these commands and the programs that they start write, only its
# owner can read: addresses, the seed of the eCash wallet. Written by
# another account (sudo), it would lock the arbiter out of its own files.
umask 077
if [ ! -O "$here/.." ]; then
    echo "run this as the owner of $(dirname "$here"), not as $(id -un)" >&2
    exit 1
fi

# The settings are in config/arbiter.env. One that is set already must say
# the same: with SPACER_NETWORK=signet on the command line and mainnet in
# the file, somebody is about to pay real money in a test.
settings="$here/../config/arbiter.env"
if [ -f "$settings" ]; then
    names=$(sed -n 's/^ *\(export  *\)\{0,1\}\([A-Z][A-Z0-9_]*\)=.*/\2/p' "$settings")
    for name in $names; do eval "before_$name=\${$name-}"; done
    set -a
    . "$settings"
    set +a
    for name in $names; do
        eval "before=\$before_$name now=\$$name"
        if [ -n "$before" ] && [ "$before" != "$now" ]; then
            echo "$name is '$before' here and '$now' in config/arbiter.env" >&2
            exit 1
        fi
    done
fi
