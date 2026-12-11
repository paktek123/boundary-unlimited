// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestValidateApproval_Covers(t *testing.T) {
	now := time.Now()
	const grant = "ids=ttcp_AbC;type=target;actions=authorize-session"
	req := Request{
		Id: "ar_1", ScopeId: "p_1", RequesterId: "u_req", State: StatePending,
		Grants: []string{grant}, Duration: time.Hour, CreatedAt: now, Version: 1,
	}
	var got []string
	approver := ApproverContext{Id: "u_app", CanApprove: true, Covers: func(g string) bool {
		got = append(got, g)
		return true
	}}
	assert.NoError(t, ValidateApproval(req, approver, now, DefaultApprovalPolicy()))
	assert.Equal(t, []string{grant}, got, "the grant is passed with its case intact")

	// Covering grants never replaces the approve action or allows self-approval.
	noApprove := approver
	noApprove.CanApprove = false
	assert.ErrorIs(t, ValidateApproval(req, noApprove, now, DefaultApprovalPolicy()), ErrApproverNotAuthorized)
	self := approver
	self.Id = "u_req"
	assert.ErrorIs(t, ValidateApproval(req, self, now, DefaultApprovalPolicy()), ErrSelfApproval)

	// An all-ids, all-actions request is never accepted through Covers.
	wild := req
	wild.Grants = []string{"ids=*;type=*;actions=*"}
	assert.ErrorIs(t, ValidateApproval(wild, approver, now, DefaultApprovalPolicy()), ErrWildcardGrant)
}
