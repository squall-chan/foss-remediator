declare module "@opencode-ai/plugin" {
  export interface ToolContext {
    agent: string;
    sessionID: string;
    directory: string;
    worktree?: string;
  }

  export interface PluginContext {
    client?: unknown;
    directory?: string;
    worktree?: string;
    $?: unknown;
  }

  export interface PluginHooks {
    "tool.execute.before"?: (
      input: { tool: string; sessionID?: string; agent?: string },
      output: { args?: Record<string, any> }
    ) => Promise<void> | void;
    "tool.execute.after"?: (
      input: { tool: string; sessionID?: string; agent?: string; args?: Record<string, any> },
      output: { title?: string; output?: string; metadata?: Record<string, any> }
    ) => Promise<void> | void;
  }

  export type Plugin = (ctx: PluginContext) => Promise<PluginHooks> | PluginHooks;

  export interface SchemaBuilder {
    string(): any;
    number(): any;
    boolean(): any;
    array(inner: any): any;
    enum(values: readonly [string, ...string[]]): any;
    object(shape: Record<string, any>): any;
  }

  export interface ToolDefinition<TArgs extends Record<string, any>> {
    description: string;
    args: TArgs;
    execute: (args: Record<string, any>, context: ToolContext) => Promise<string> | string;
  }

  export const tool: (<TArgs extends Record<string, any>>(
    def: ToolDefinition<TArgs>
  ) => ToolDefinition<TArgs>) & { schema: SchemaBuilder };
}
