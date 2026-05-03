export interface ExtensionMessage {
  type: 'CHUNK' | 'METADATA' | 'BLOCK' | 'DONE' | 'ERROR' | 'IDENTITY';
  text?: string;
  metadata?: {
    riskScore?: number;
    riskLevel?: string;
    warning?: string;
    requestId?: string;
  };
  error?: string;
  violationMessage?: string;
  identity?: {
    name: string;
    department: string;
  };
}

export interface WebviewMessage {
  type: 'READY' | 'PROMPT' | 'ABORT';
  text?: string;
}
