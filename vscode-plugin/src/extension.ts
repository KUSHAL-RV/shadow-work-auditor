import * as vscode from 'vscode';
import { ChatPanel } from './ChatPanel';

export function activate(context: vscode.ExtensionContext) {
  const startChatCommand = vscode.commands.registerCommand('shadowWork.startChat', () => {
    ChatPanel.render(context.extensionUri);
  });

  context.subscriptions.push(startChatCommand);
}
