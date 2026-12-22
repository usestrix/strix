import { Component, type ReactNode } from "react";

/**
 * Text from the scanned target can make a renderer throw (deeply nested Markdown
 * overflows the stack). Without this React would drop the whole page, approvals included.
 */
export class Guard extends Component<{ fallback: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? <p className="raw">{this.props.fallback.slice(0, 5000)}</p> : this.props.children;
  }
}
