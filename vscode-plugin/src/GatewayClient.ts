import fetch, { Response } from 'node-fetch';
import { ExtensionMessage } from './shared/types';
import * as vscode from 'vscode';

export class GatewayClient {
  private abortController: AbortController | null = null;

  constructor(
    private readonly gatewayUrl: string,
    private readonly apiKey: string
  ) {}

  public abort() {
    if (this.abortController) {
      this.abortController.abort();
      this.abortController = null;
    }
  }

  public async sendPrompt(
    prompt: string,
    onMessage: (msg: ExtensionMessage) => void
  ) {
    this.abortController = new AbortController();
    const timeout = setTimeout(() => this.abort(), 30000); // 30s timeout

    try {
      const response = await fetch(this.gatewayUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({
          model: 'mock-model',
          messages: [{ role: 'user', content: prompt }],
          stream: true,
        }),
        signal: this.abortController.signal as any,
      });

      clearTimeout(timeout);

      // Handle Header-First Metadata
      const riskScore = response.headers.get('x-shadow-work-risk-score');
      const riskLevel = response.headers.get('x-shadow-work-risk-level');
      const warning = response.headers.get('x-shadow-work-warning');

      onMessage({
        type: 'METADATA',
        metadata: {
          riskScore: riskScore ? parseFloat(riskScore) : undefined,
          riskLevel: riskLevel || undefined,
          warning: warning || undefined,
        },
      });

      if (!response.ok) {
        if (response.status === 403) {
          const errData = await response.json() as any;
          onMessage({
            type: 'BLOCK',
            violationMessage: errData.error?.message || errData.message || 'Blocked by Policy Engine',
          });
          return;
        }
        throw new Error(`HTTP Error ${response.status}`);
      }

      // Stream handling
      const body = response.body;
      if (!body) throw new Error('No response body');

      body.on('data', (chunk: Buffer) => {
        const lines = chunk.toString().split('\n').filter((l: string) => l.trim() !== '');
        for (const line of lines) {
          if (line.startsWith('data: ')) {
            const dataStr = line.replace('data: ', '');
            if (dataStr === '[DONE]') {
              onMessage({ type: 'DONE' });
              return;
            }
            try {
              const parsed = JSON.parse(dataStr);
              const content = parsed.choices?.[0]?.delta?.content;
              if (content) {
                onMessage({ type: 'CHUNK', text: content });
              }
            } catch (e) {
              // Ignore parse errors on partial chunks
            }
          }
        }
      });

      body.on('end', () => {
        onMessage({ type: 'DONE' });
      });

      body.on('error', (err: any) => {
        if (err.name !== 'AbortError') {
          onMessage({ type: 'ERROR', error: err.message });
        }
      });

    } catch (error: any) {
      clearTimeout(timeout);
      if (error.name === 'AbortError') {
        onMessage({ type: 'ERROR', error: 'Request aborted or timed out.' });
      } else {
        onMessage({ type: 'ERROR', error: error.message || 'Unknown error' });
      }
    }
  }

  public async fetchIdentity(onMessage: (msg: ExtensionMessage) => void) {
    try {
      // Assuming the gatewayUrl ends with /v1/chat/completions, we need the base /api/me
      const baseUrl = this.gatewayUrl.replace('/v1/chat/completions', '');
      const response = await fetch(`${baseUrl}/api/me`, {
        headers: { 'Authorization': `Bearer ${this.apiKey}` },
      });
      if (response.ok) {
        const data = await response.json() as any;
        onMessage({
          type: 'IDENTITY',
          identity: {
            name: data.name,
            department: data.department,
          },
        });
      }
    } catch (e) {
      // Fail silently for identity fetch
    }
  }
}
