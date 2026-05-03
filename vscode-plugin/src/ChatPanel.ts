import * as vscode from 'vscode';
import { GatewayClient } from './GatewayClient';
import { WebviewMessage } from './shared/types';

export class ChatPanel {
  public static currentPanel: ChatPanel | undefined;
  private readonly _panel: vscode.WebviewPanel;
  private _disposables: vscode.Disposable[] = [];
  private gatewayClient: GatewayClient | null = null;

  private constructor(panel: vscode.WebviewPanel, extensionUri: vscode.Uri) {
    this._panel = panel;
    this._panel.onDidDispose(() => this.dispose(), null, this._disposables);
    this._panel.webview.html = this._getWebviewContent(this._panel.webview, extensionUri);
    this._setWebviewMessageListener(this._panel.webview);
  }

  public static render(extensionUri: vscode.Uri) {
    if (ChatPanel.currentPanel) {
      ChatPanel.currentPanel._panel.reveal(vscode.ViewColumn.One);
    } else {
      const panel = vscode.window.createWebviewPanel(
        'shadowWorkChat',
        'Shadow-Work Auditor',
        vscode.ViewColumn.One,
        {
          enableScripts: true,
          localResourceRoots: [vscode.Uri.joinPath(extensionUri, 'webview-ui/dist')],
          retainContextWhenHidden: true,
        }
      );

      ChatPanel.currentPanel = new ChatPanel(panel, extensionUri);
    }
  }

  public dispose() {
    ChatPanel.currentPanel = undefined;
    this._panel.dispose();
    while (this._disposables.length) {
      const disposable = this._disposables.pop();
      if (disposable) {
        disposable.dispose();
      }
    }
    if (this.gatewayClient) {
      this.gatewayClient.abort();
    }
  }

  private _setWebviewMessageListener(webview: vscode.Webview) {
    webview.onDidReceiveMessage(
      (message: WebviewMessage) => {
        const config = vscode.workspace.getConfiguration('shadowWork');
        const apiKey = config.get<string>('apiKey');
        const gatewayUrl = config.get<string>('gatewayUrl');

        if (!apiKey || !gatewayUrl) {
          webview.postMessage({ type: 'ERROR', error: 'Please configure API Key and Gateway URL in settings.' });
          return;
        }

        if (message.type === 'READY') {
          const config = vscode.workspace.getConfiguration('shadowWork');
          const apiKey = config.get<string>('apiKey');
          const gatewayUrl = config.get<string>('gatewayUrl');
          if (apiKey && gatewayUrl) {
            this.gatewayClient = new GatewayClient(gatewayUrl, apiKey);
            this.gatewayClient.fetchIdentity((extMsg) => {
              webview.postMessage(extMsg);
            });
          }
        } else if (message.type === 'PROMPT') {
          if (this.gatewayClient) this.gatewayClient.abort();
          
          this.gatewayClient = new GatewayClient(gatewayUrl, apiKey);
          this.gatewayClient.sendPrompt(message.text || '', (extMsg) => {
            webview.postMessage(extMsg);
          });
        } else if (message.type === 'ABORT') {
          if (this.gatewayClient) this.gatewayClient.abort();
        }
      },
      undefined,
      this._disposables
    );
  }

  private _getWebviewContent(webview: vscode.Webview, extensionUri: vscode.Uri) {
    const scriptUri = webview.asWebviewUri(vscode.Uri.joinPath(extensionUri, 'webview-ui', 'dist', 'assets', 'index.js'));
    const styleUri = webview.asWebviewUri(vscode.Uri.joinPath(extensionUri, 'webview-ui', 'dist', 'assets', 'index.css'));

    return `<!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Shadow-Work</title>
        <link rel="stylesheet" type="text/css" href="${styleUri}">
      </head>
      <body>
        <div id="root"></div>
        <script type="module" src="${scriptUri}"></script>
      </body>
      </html>`;
  }
}
