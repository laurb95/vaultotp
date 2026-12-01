Put the `build-manifest.sig` of the release you are deploying here (the update
script `deploy/update.sh` does it for you). The Docker build then checks that the
code it built is byte-for-byte the signed release and refuses to build otherwise.
Without a signature file the image is built unsigned (development).
