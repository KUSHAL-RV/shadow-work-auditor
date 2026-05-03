import { useState, useEffect, useRef } from 'react';
import { ShieldAlert, AlertTriangle } from 'lucide-react';

interface ChatMessage {
  id: string;
  role: 'user' | 'ai';
  text: string;
  riskScore?: number;
  riskLevel?: string;
  warning?: string;
  blocked?: boolean;
  violationMessage?: string;
}

// Initialize VS Code API
declare global {
  function acquireVsCodeApi(): any;
}
const vscodeApi = typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : { postMessage: () => {} };

export default function App() {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [isStreaming, setIsStreaming] = useState(false);
  const [identity, setIdentity] = useState<{name: string, department: string} | null>(null);
  const messagesEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    vscodeApi.postMessage({ type: 'READY' });
  }, []);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      const msg = event.data;
      switch (msg.type) {
        case 'IDENTITY':
          setIdentity(msg.identity);
          break;
        case 'METADATA':
          setMessages((prev: ChatMessage[]) => {
            const newArr = [...prev];
            const lastAi = newArr[newArr.length - 1];
            if (lastAi && lastAi.role === 'ai') {
              lastAi.riskScore = msg.metadata.riskScore;
              lastAi.riskLevel = msg.metadata.riskLevel;
              lastAi.warning = msg.metadata.warning;
            }
            return newArr;
          });
          break;
        case 'CHUNK':
          setMessages((prev: ChatMessage[]) => {
            const newArr = [...prev];
            const lastAi = newArr[newArr.length - 1];
            if (lastAi && lastAi.role === 'ai') {
              lastAi.text += msg.text;
            }
            return newArr;
          });
          break;
        case 'BLOCK':
          setMessages((prev: ChatMessage[]) => {
            const newArr = [...prev];
            const lastAi = newArr[newArr.length - 1];
            if (lastAi && lastAi.role === 'ai') {
              lastAi.blocked = true;
              lastAi.violationMessage = msg.violationMessage;
              lastAi.text = 'Request blocked by compliance policy.';
            }
            return newArr;
          });
          setIsStreaming(false);
          break;
        case 'DONE':
        case 'ERROR':
          setIsStreaming(false);
          if (msg.error) {
            setMessages((prev: ChatMessage[]) => [
              ...prev,
              { id: Date.now().toString(), role: 'ai', text: `Error: ${msg.error}` }
            ]);
          }
          break;
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, []);

  const sendMessage = () => {
    if (!input.trim() || isStreaming) return;

    const userMsg: ChatMessage = { id: Date.now().toString(), role: 'user', text: input };
    const aiPlaceholder: ChatMessage = { id: (Date.now() + 1).toString(), role: 'ai', text: '' };
    
    setMessages((prev: ChatMessage[]) => [...prev, userMsg, aiPlaceholder]);
    setInput('');
    setIsStreaming(true);

    vscodeApi.postMessage({ type: 'PROMPT', text: userMsg.text });
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  const handleAbort = () => {
    vscodeApi.postMessage({ type: 'ABORT' });
    setIsStreaming(false);
  };

  return (
    <div className="chat-container">
      {identity && (
        <div className="identity-header">
          <span className="user-icon">👤</span>
          <strong>{identity.name}</strong>
          <span className="dept-tag">{identity.department}</span>
        </div>
      )}
      <div className="messages">
        {messages.map((m) => (
          <div key={m.id} className={`message ${m.role}`}>
            {m.role === 'ai' && m.riskLevel && (
              <div className={`risk-badge risk-${m.riskLevel}`}>
                {m.riskLevel} ({m.riskScore})
              </div>
            )}
            
            {m.role === 'ai' && m.warning && !m.blocked && (
              <div className="warning-banner">
                <AlertTriangle size={14} style={{ display: 'inline', marginRight: '6px', verticalAlign: 'text-bottom' }} />
                {m.warning}
              </div>
            )}

            {m.role === 'ai' && m.blocked && (
              <div className="block-banner">
                <ShieldAlert size={16} style={{ display: 'inline', marginRight: '6px', verticalAlign: 'text-bottom' }} />
                <strong>POLICY VIOLATION</strong><br/>
                {m.violationMessage}
              </div>
            )}

            <div style={{ whiteSpace: 'pre-wrap' }}>{m.text}</div>
          </div>
        ))}
        <div ref={messagesEndRef} />
      </div>

      <div className="input-area">
        <input
          value={input}
          onChange={(e: any) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Ask Shadow-Work..."
          disabled={isStreaming}
        />
        {isStreaming ? (
          <button className="send-btn" onClick={handleAbort} style={{ backgroundColor: '#c62828' }}>
            Stop
          </button>
        ) : (
          <button className="send-btn" onClick={sendMessage} disabled={!input.trim()}>
            Send
          </button>
        )}
      </div>
    </div>
  );
}
