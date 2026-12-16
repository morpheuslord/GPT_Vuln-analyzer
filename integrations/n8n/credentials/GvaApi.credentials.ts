import type { IAuthenticateGeneric, ICredentialTestRequest, ICredentialType, INodeProperties } from 'n8n-workflow';

export class GvaApi implements ICredentialType {
	name = 'gvaApi';
	displayName = 'GVA API';
	documentationUrl = 'https://github.com/morpheuslord/GPT_Vuln-analyzer/tree/main/integrations/n8n';

	properties: INodeProperties[] = [
		{
			displayName: 'Base URL',
			name: 'baseUrl',
			type: 'string',
			default: 'http://127.0.0.1:8000',
			placeholder: 'https://gva.example.com',
			description: 'Where `gva serve` is reachable from n8n',
		},
		{
			displayName: 'API Token',
			name: 'apiToken',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			description: 'The GVA_API_TOKEN the server was started with. Leave empty only for a loopback server without a token.',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: { headers: { Authorization: '=Bearer {{$credentials.apiToken}}' } },
	};

	// /health needs no auth, so test an authenticated endpoint instead.
	test: ICredentialTestRequest = {
		request: { baseURL: '={{$credentials.baseUrl}}', url: '/tools', method: 'GET' },
	};
}
