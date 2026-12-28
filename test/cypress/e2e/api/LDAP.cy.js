/// <reference types="cypress" />

describe('LDAP defaults and access control', () => {
	it('Exposes disabled status but not private configuration to unauthenticated clients', () => {
		cy.request('/api/ldap/status').its('body').should('deep.equal', {enabled: false});
		for (const method of ['GET', 'PUT']) {
			cy.request({
				method,
				url: '/api/ldap',
				failOnStatusCode: false,
				...(method === 'PUT' ? {body: {enabled: true}} : {}),
			}).its('status').should('eq', 403);
		}
		cy.request({
			method: 'POST',
			url: '/api/ldap/test',
			body: {},
			failOnStatusCode: false,
		}).its('status').should('eq', 403);
	});

	it('Rejects an LDAP login when disabled without changing the existing login API', () => {
		cy.request({
			method: 'POST',
			url: '/api/tokens',
			body: {identity: 'alice', secret: 'example-password', provider: 'ldap'},
			failOnStatusCode: false,
		}).then((response) => {
			expect(response.status).to.equal(400);
			expect(response.body.error.message_i18n).to.equal('error.invalid-auth');
		});
	});
});
