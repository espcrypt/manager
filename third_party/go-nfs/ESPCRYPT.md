github.com/willscott/go-nfs v0.1.0 with one change (nfs_onwrite.go, nfs_oncommit.go):
a write that the client calls unstable is answered as unstable, and COMMIT calls
Sync on the file. The original answers every write as already on the disk, so the
server would have to save after each block.
