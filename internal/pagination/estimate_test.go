// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package pagination

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Postgres reports -1 rows for a table that was never vacuumed or analyzed, so
// the estimate can be negative. A negative estimate must never reach a client,
// which may size a buffer from it as an unsigned number.
func Test_ListEstimatedCountIsNeverNegative(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, tc := range map[string]struct {
		estimate int
		want     int
	}{
		"negative is zero":       {estimate: -5, want: 0},
		"minus one is zero":      {estimate: -1, want: 0},
		"zero stays zero":        {estimate: 0, want: 0},
		"positive is left alone": {estimate: 7, want: 7},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			items := []*testType{
				{ID: "i_1", CreateTime: fiveDaysAgo, UpdateTime: fiveDaysAgo},
				{ID: "i_2", CreateTime: fiveDaysAgo.Add(time.Second), UpdateTime: fiveDaysAgo.Add(time.Second)},
			}
			listItemsFn := func(ctx context.Context, prevPageLast *testType, limit int) ([]*testType, time.Time, error) {
				if limit < len(items) {
					return items[:limit], listReturnTime, nil
				}
				return items, listReturnTime, nil
			}
			filterItemFn := func(ctx context.Context, item *testType) (bool, error) { return true, nil }
			estimatedCountFn := func(ctx context.Context) (int, error) { return tc.estimate, nil }

			// A page size of 1 over two items makes the listing incomplete, so
			// the estimate is requested.
			resp, err := List(ctx, []byte("some hash"), 1, filterItemFn, listItemsFn, estimatedCountFn)
			require.NoError(t, err)
			require.False(t, resp.CompleteListing)
			assert.Equal(t, tc.want, resp.EstimatedItemCount)
		})
	}
}
