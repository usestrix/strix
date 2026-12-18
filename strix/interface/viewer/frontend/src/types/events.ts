export interface AgentNode {
  id: string;
  name: string;
  task: string;
  status: "running" | "completed" | "failed" | "error";
  parentId: string | null;
  children: string[];
  createdAt: string;
  toolCount: number;
  messageCount: number;
}

export interface ToolRendererProps {
  toolName: string;
  args: Record<string, unknown>;
  result: unknown;
  status: "running" | "completed" | "failed" | "error";
  /**
   * Set only on a call to a tool from an MCP server the user connected: the name
   * they gave that connection, and the server's own name for the tool. Every MCP
   * call goes through the `call_mcp` / `describe_mcp` dispatch tools, so the
   * engine reads both out of the call's arguments; `describe_mcp` inspects a
   * connection and leaves `mcpTool` empty.
   */
  mcpConnection?: string | null;
  mcpTool?: string | null;
}
