# Local folders and files

```text
gva ingest ./logs
gva ingest /var/log/auth.log
gva ingest file:///srv/exports/cloudtrail/
```

No extra beyond `ingest` is needed.

* The folder is walked recursively and keys are the paths relative to it, in sorted order, so
  `--cursor` works the same way as for buckets.
* Only regular files are read. FIFOs, sockets and device files are skipped, because reading one
  can block for ever.
* Symbolic links are skipped unless `--follow-symlinks` is given. When they are followed, each
  real directory is visited once (so a link loop ends) and nothing outside the folder you named
  is read, wherever a link points.
* Compressed files (`.gz`, `.bz2`, `.xz`, or any name, since compression is recognised by magic
  bytes) are read the same way as in a bucket, with the same caps.
* The identity line shows the local user (`Reading as local user alice (uid 1000)`).
