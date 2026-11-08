package archive

import "errors"

// The reconciler owns a separate lease and may legitimately requeue/reassign a
// member while an archiver is verifying an uploaded object outside the writer.
var errSegmentSuperseded = errors.New("archive member assignment changed")
