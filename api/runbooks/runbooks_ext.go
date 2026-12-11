// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/paktek123/boundary-unlimited/api"
)

// This file is hand-written, not generated. The generator only produces read
// and delete for runbooks, so create, update and list are written here. The
// controller accepts create and update only as a pin (commit SHA and script
// path), so the client refuses an unpinned reference before sending anything.

// RunbookCreateResult is the result of Create.
type RunbookCreateResult struct {
	Item     *Runbook
	Response *api.Response
}

// GetItem returns the created runbook.
func (n RunbookCreateResult) GetItem() *Runbook {
	return n.Item
}

// GetResponse returns the raw API response.
func (n RunbookCreateResult) GetResponse() *api.Response {
	return n.Response
}

// RunbookUpdateResult is the result of Update.
type RunbookUpdateResult struct {
	Item     *Runbook
	Response *api.Response
}

// GetItem returns the updated runbook.
func (n RunbookUpdateResult) GetItem() *Runbook {
	return n.Item
}

// GetResponse returns the raw API response.
func (n RunbookUpdateResult) GetResponse() *api.Response {
	return n.Response
}

// RunbookListResult is the result of List. It holds one page only.
type RunbookListResult struct {
	Items        []*Runbook
	ResponseType string
	ListToken    string
	Response     *api.Response
}

// isFullHexSHA reports whether s is a full-length lowercase hex git object
// name (40 characters for SHA-1, 64 for SHA-256).
func isFullHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// validatePin refuses a reference that is not pinned to a full commit SHA and
// a script path. It never inspects or sends a script body.
func validatePin(item *Runbook) error {
	if !isFullHexSHA(item.CommitSha) {
		return fmt.Errorf("commit_sha must be a full-length lowercase hex commit SHA")
	}
	if strings.TrimSpace(item.ScriptPath) == "" {
		return fmt.Errorf("script_path is required")
	}
	return nil
}

// pinnedBody returns a copy of item with only the fields a create or update
// may send. The server assigns the id and the stored version.
func pinnedBody(item *Runbook) *Runbook {
	return &Runbook{
		ScopeId:     item.ScopeId,
		Name:        item.Name,
		Description: item.Description,
		Interpreter: item.Interpreter,
		CommitSha:   item.CommitSha,
		ScriptPath:  item.ScriptPath,
		Version:     item.Version,
	}
}

// Create stores a pinned runbook definition in item.ScopeId.
func (c *Client) Create(ctx context.Context, item *Runbook, opt ...Option) (*RunbookCreateResult, error) {
	if item == nil {
		return nil, fmt.Errorf("nil item passed into Create request")
	}
	if item.ScopeId == "" {
		return nil, fmt.Errorf("empty scope_id value passed into Create request")
	}
	if err := validatePin(item); err != nil {
		return nil, fmt.Errorf("refusing to create unpinned runbook: %w", err)
	}
	if c.client == nil {
		return nil, fmt.Errorf("nil client")
	}
	_, apiOpts := getOpts(opt...)
	req, err := c.client.NewRequest(ctx, "POST", "runbooks", pinnedBody(item), apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("error creating Create request: %w", err)
	}
	resp, err := c.client.Do(req, apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("error performing client request during Create call: %w", err)
	}
	target := &RunbookCreateResult{Item: new(Runbook)}
	apiErr, err := resp.Decode(target.Item)
	if err != nil {
		return nil, fmt.Errorf("error decoding Create response: %w", err)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	target.Response = resp
	return target, nil
}

// Update replaces the pin and metadata of runbook id. item.Version must be the
// version the caller read, or the server refuses the update.
func (c *Client) Update(ctx context.Context, id string, item *Runbook, opt ...Option) (*RunbookUpdateResult, error) {
	if id == "" {
		return nil, fmt.Errorf("empty id value passed into Update request")
	}
	if item == nil {
		return nil, fmt.Errorf("nil item passed into Update request")
	}
	if item.Version == 0 {
		return nil, fmt.Errorf("version is required for Update request")
	}
	if err := validatePin(item); err != nil {
		return nil, fmt.Errorf("refusing to update to an unpinned runbook: %w", err)
	}
	if c.client == nil {
		return nil, fmt.Errorf("nil client")
	}
	_, apiOpts := getOpts(opt...)
	req, err := c.client.NewRequest(ctx, "PATCH", fmt.Sprintf("runbooks/%s", url.PathEscape(id)), pinnedBody(item), apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("error creating Update request: %w", err)
	}
	resp, err := c.client.Do(req, apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("error performing client request during Update call: %w", err)
	}
	target := &RunbookUpdateResult{Item: new(Runbook)}
	apiErr, err := resp.Decode(target.Item)
	if err != nil {
		return nil, fmt.Errorf("error decoding Update response: %w", err)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	target.Response = resp
	return target, nil
}

// List fetches one page of runbooks in scopeId. Use WithFilter,
// WithListToken and WithPageSize to page through the results.
// WithClientDirectedPagination and WithResourcePathOverride are not applied
// by List and it always returns a single page.
func (c *Client) List(ctx context.Context, scopeId string, opt ...Option) (*RunbookListResult, error) {
	if scopeId == "" {
		return nil, fmt.Errorf("empty scope_id value passed into List request")
	}
	if c.client == nil {
		return nil, fmt.Errorf("nil client")
	}
	opts, apiOpts := getOpts(opt...)
	req, err := c.client.NewRequest(ctx, "GET", "runbooks", nil, apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("error creating List request: %w", err)
	}
	q := url.Values{}
	q.Set("scope_id", scopeId)
	if opts.withFilter != "" {
		q.Set("filter", opts.withFilter)
	}
	if opts.withListToken != "" {
		q.Set("list_token", opts.withListToken)
	}
	if opts.withPageSize != 0 {
		q.Set("page_size", fmt.Sprint(opts.withPageSize))
	}
	req.URL.RawQuery = q.Encode()
	resp, err := c.client.Do(req, apiOpts...)
	if err != nil {
		return nil, fmt.Errorf("error performing client request during List call: %w", err)
	}
	var body struct {
		Items        []*Runbook `json:"items"`
		ResponseType string     `json:"response_type"`
		ListToken    string     `json:"list_token"`
	}
	apiErr, err := resp.Decode(&body)
	if err != nil {
		return nil, fmt.Errorf("error decoding List response: %w", err)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	return &RunbookListResult{
		Items:        body.Items,
		ResponseType: body.ResponseType,
		ListToken:    body.ListToken,
		Response:     resp,
	}, nil
}

// GetItems returns the runbooks on this page.
func (n RunbookListResult) GetItems() []*Runbook {
	return n.Items
}

// GetResponse returns the HTTP response of the List request.
func (n RunbookListResult) GetResponse() *api.Response {
	return n.Response
}
