import type { AntseedProviderPlugin } from "@antseed/node";

export declare const DEFAULT_AI_SHIELD_BASE_URL: string;
export declare const DEFAULT_AI_SHIELD_SERVICES: readonly string[];
export declare function buildServiceApiProtocols(
  services: string[],
): Record<string, ["openai-chat-completions"]> | undefined;
export declare function buildAiShieldProviderConfig(config?: Record<string, string>): Record<string, unknown>;
export declare function createAiShieldPlugin(providerCoreLoader?: () => Promise<unknown>): AntseedProviderPlugin;

declare const plugin: AntseedProviderPlugin;
export default plugin;
