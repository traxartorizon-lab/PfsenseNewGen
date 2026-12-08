// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"bytes"
	"sync"
)

type outputBudget struct {
	mu       sync.Mutex
	used     int
	exceeded bool
}
type boundedOutput struct {
	budget *outputBudget
	data   bytes.Buffer
}

// Only Write is implemented: io.Copy cannot bypass the shared stdout/stderr cap
// through a bytes.Buffer ReaderFrom optimization.
func (b *boundedOutput) Write(p []byte) (int, error) {
	b.budget.mu.Lock()
	defer b.budget.mu.Unlock()
	if len(p) > maxOutput-b.budget.used {
		b.budget.exceeded = true
		return 0, ErrOutputLimit
	}
	b.budget.used += len(p)
	return b.data.Write(p)
}
