# 0013-oci-image-input

Scan an OCI image layout or a `docker save` / `podman save` archive directly (`--image`), without a container
runtime: layers and whiteouts are unpacked safely into a private temporary directory, then the 0008 `--root`
path scans it.
