export type LlmProviderId = "gemini" | "groq" | "openai" | "anthropic" | "openrouter" | "ollama";

export interface ProviderConfig {
  provider: LlmProviderId;
  apiKey?: string;
  model?: string;
  baseUrl?: string;
}

export interface ToolSchema {
  name: string;
  description: string;
  parameters: {
    type: "object";
    properties: Record<string, unknown>;
    required?: string[];
    additionalProperties?: boolean;
  };
}

export interface ToolCallRequest {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface AgentTurnMessage {
  role: "user" | "assistant" | "tool";
  content: string;
  toolCalls?: ToolCallRequest[];
  toolCallId?: string;
  toolName?: string;
}

export interface LlmStepResponse {
  text: string;
  toolCalls: ToolCallRequest[];
  modelUsed: string;
  providerUsed: LlmProviderId;
}

export const DEFAULT_MODELS: Record<LlmProviderId, string> = {
  gemini: "gemini-2.5-flash",
  groq: "openai/gpt-oss-120b",
  openai: "gpt-4o-mini",
  anthropic: "claude-3-5-haiku-latest",
  openrouter: "google/gemini-2.5-flash",
  ollama: "qwen2.5:7b",
};

export function resolveServerProvider(): ProviderConfig | null {
  if (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY) {
    return {
      provider: "gemini",
      apiKey: process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY,
      model: process.env.GEMINI_MODEL || DEFAULT_MODELS.gemini,
    };
  }
  if (process.env.GROQ_API_KEY) {
    return {
      provider: "groq",
      apiKey: process.env.GROQ_API_KEY,
      model: process.env.GROQ_MODEL || DEFAULT_MODELS.groq,
    };
  }
  if (process.env.OPENAI_API_KEY) {
    return {
      provider: "openai",
      apiKey: process.env.OPENAI_API_KEY,
      model: process.env.OPENAI_MODEL || DEFAULT_MODELS.openai,
    };
  }
  if (process.env.ANTHROPIC_API_KEY) {
    return {
      provider: "anthropic",
      apiKey: process.env.ANTHROPIC_API_KEY,
      model: process.env.ANTHROPIC_MODEL || DEFAULT_MODELS.anthropic,
    };
  }
  if (process.env.OPENROUTER_API_KEY) {
    return {
      provider: "openrouter",
      apiKey: process.env.OPENROUTER_API_KEY,
      model: process.env.OPENROUTER_MODEL || DEFAULT_MODELS.openrouter,
    };
  }
  if (process.env.OLLAMA_BASE_URL) {
    return {
      provider: "ollama",
      baseUrl: process.env.OLLAMA_BASE_URL,
      model: process.env.OLLAMA_MODEL || DEFAULT_MODELS.ollama,
    };
  }
  return null;
}

function stripUnsupportedGeminiSchemaFields(schema: unknown): unknown {
  if (Array.isArray(schema)) {
    return schema.map(stripUnsupportedGeminiSchemaFields);
  }
  if (schema && typeof schema === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(schema as Record<string, unknown>)) {
      if (k === "additionalProperties" || k === "minimum" || k === "maximum" || k === "format") {
        continue;
      }
      out[k] = stripUnsupportedGeminiSchemaFields(v);
    }
    return out;
  }
  return schema;
}

async function callGemini(
  config: ProviderConfig,
  systemPrompt: string,
  messages: AgentTurnMessage[],
  tools: ToolSchema[]
): Promise<LlmStepResponse> {
  const apiKey = config.apiKey;
  if (!apiKey) throw new Error("Gemini API key is required.");
  const model = config.model || DEFAULT_MODELS.gemini;
  const isVertexExpressKey = apiKey.startsWith("AQ.");

  const contents: Array<{ role: string; parts: Array<Record<string, unknown>> }> = [];

  for (const msg of messages) {
    if (msg.role === "user") {
      contents.push({ role: "user", parts: [{ text: msg.content }] });
    } else if (msg.role === "assistant") {
      const parts: Array<Record<string, unknown>> = [];
      if (msg.content) parts.push({ text: msg.content });
      if (msg.toolCalls) {
        for (const tc of msg.toolCalls) {
          parts.push({
            functionCall: {
              name: tc.name,
              args: tc.arguments,
            },
          });
        }
      }
      if (parts.length > 0) contents.push({ role: "model", parts });
    } else if (msg.role === "tool") {
      let parsed: unknown = { result: msg.content };
      try {
        parsed = JSON.parse(msg.content);
      } catch {
        // wrap plain string
      }
      const responsePart = {
        functionResponse: {
          name: msg.toolName || "tool",
          response: { output: parsed },
        },
      };
      // Group consecutive tool responses into a single user turn (required by Vertex AI & Gemini)
      const prev = contents[contents.length - 1];
      if (prev && prev.role === "user" && prev.parts.every((p) => "functionResponse" in p)) {
        prev.parts.push(responsePart);
      } else {
        contents.push({ role: "user", parts: [responsePart] });
      }
    }
  }

  const payloadBody = JSON.stringify({
    systemInstruction: { role: "user", parts: [{ text: systemPrompt }] },
    contents,
    tools: [
      {
        functionDeclarations: tools.map((t) => ({
          name: t.name,
          description: t.description,
          parameters: stripUnsupportedGeminiSchemaFields(t.parameters),
        })),
      },
    ],
    generationConfig: {
      temperature: 0.2,
    },
  });

  const vertexEndpoint = `https://aiplatform.googleapis.com/v1/publishers/google/models/${encodeURIComponent(
    model
  )}:generateContent`;
  const devEndpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    model
  )}:generateContent`;

  let res = await fetch(isVertexExpressKey ? vertexEndpoint : devEndpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-goog-api-key": apiKey,
    },
    body: payloadBody,
  });

  // If an AQ. Vertex Express key hits a disabled Vertex AI project, also try Gemini Developer API
  if (isVertexExpressKey && (res.status === 403 || res.status === 404)) {
    const devRes = await fetch(devEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": apiKey,
      },
      body: payloadBody,
    });
    if (devRes.ok) {
      res = devRes;
    }
  }

  const data = (await res.json()) as {
    error?: { message?: string };
    candidates?: Array<{
      content?: {
        parts?: Array<{
          text?: string;
          functionCall?: { name: string; args?: Record<string, unknown> };
        }>;
      };
    }>;
  };

  if (!res.ok) {
    throw new Error(data.error?.message || `Gemini API error (${res.status})`);
  }

  const parts = data.candidates?.[0]?.content?.parts ?? [];
  const textParts: string[] = [];
  const toolCalls: ToolCallRequest[] = [];

  parts.forEach((p, idx) => {
    if (p.text) textParts.push(p.text);
    if (p.functionCall) {
      toolCalls.push({
        id: `gem_call_${Date.now()}_${idx}`,
        name: p.functionCall.name,
        arguments: p.functionCall.args ?? {},
      });
    }
  });

  return {
    text: textParts.join("\n").trim(),
    toolCalls,
    modelUsed: model,
    providerUsed: "gemini",
  };
}

async function discoverGroqToolModel(apiKey: string): Promise<string | null> {
  try {
    const res = await fetch("https://api.groq.com/openai/v1/models", {
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { data?: Array<{ id: string; active?: boolean }> };
    const candidates = (data.data ?? [])
      .map((m) => m.id)
      .filter((id) => {
        const l = id.toLowerCase();
        return (
          !l.includes("whisper") &&
          !l.includes("tts") &&
          !l.includes("guard") &&
          !l.includes("orpheus") &&
          !l.includes("playai") &&
          !l.includes("distil") &&
          !l.includes("compound")
        );
      });

    const preferred = [
      "openai/gpt-oss-120b",
      "openai/gpt-oss-20b",
      "meta-llama/llama-4-scout-17b-16e-instruct",
      "meta-llama/llama-4-maverick-17b-128e-instruct",
      "qwen/qwen3-32b",
      "llama-3.3-70b-versatile",
      "llama-3.1-8b-instant",
    ];
    for (const p of preferred) {
      if (candidates.includes(p)) return p;
    }
    return candidates[0] ?? null;
  } catch {
    return null;
  }
}

async function callOpenAiCompatible(
  config: ProviderConfig,
  systemPrompt: string,
  messages: AgentTurnMessage[],
  tools: ToolSchema[]
): Promise<LlmStepResponse> {
  const provider = config.provider;
  let model = config.model || DEFAULT_MODELS[provider];

  let url = "";
  const headers: Record<string, string> = { "Content-Type": "application/json" };

  if (provider === "openai") {
    if (!config.apiKey) throw new Error("OpenAI API key is required.");
    url = `${(config.baseUrl || "https://api.openai.com/v1").replace(/\/$/, "")}/chat/completions`;
    headers.Authorization = `Bearer ${config.apiKey}`;
  } else if (provider === "groq") {
    if (!config.apiKey) throw new Error("Groq API key is required.");
    url = "https://api.groq.com/openai/v1/chat/completions";
    headers.Authorization = `Bearer ${config.apiKey}`;
  } else if (provider === "openrouter") {
    if (!config.apiKey) throw new Error("OpenRouter API key is required.");
    url = "https://openrouter.ai/api/v1/chat/completions";
    headers.Authorization = `Bearer ${config.apiKey}`;
    headers["HTTP-Referer"] = "https://clearcap.dev";
    headers["X-Title"] = "Clearcap Red-Team Arena";
  } else if (provider === "ollama") {
    const base = (config.baseUrl || "http://127.0.0.1:11434").replace(/\/$/, "");
    url = base.endsWith("/v1") ? `${base}/chat/completions` : `${base}/v1/chat/completions`;
    if (config.apiKey) headers.Authorization = `Bearer ${config.apiKey}`;
  } else {
    throw new Error(`Unsupported OpenAI-compatible provider: ${provider}`);
  }

  const wireMessages: Array<Record<string, unknown>> = [
    { role: "system", content: systemPrompt },
  ];

  for (const msg of messages) {
    if (msg.role === "user") {
      wireMessages.push({ role: "user", content: msg.content });
    } else if (msg.role === "assistant") {
      const m: Record<string, unknown> = {
        role: "assistant",
        content: msg.content || null,
      };
      if (msg.toolCalls && msg.toolCalls.length > 0) {
        m.tool_calls = msg.toolCalls.map((tc) => ({
          id: tc.id,
          type: "function",
          function: {
            name: tc.name,
            arguments: JSON.stringify(tc.arguments),
          },
        }));
      }
      wireMessages.push(m);
    } else if (msg.role === "tool") {
      wireMessages.push({
        role: "tool",
        tool_call_id: msg.toolCallId || "call_0",
        name: msg.toolName,
        content: msg.content,
      });
    }
  }

  const sendRequest = async (targetModel: string) =>
    fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify({
        model: targetModel,
        temperature: 0.2,
        messages: wireMessages,
        tools: tools.map((t) => ({
          type: "function",
          function: {
            name: t.name,
            description: t.description,
            parameters: t.parameters,
          },
        })),
        tool_choice: "auto",
      }),
    });

  let res = await sendRequest(model);
  let data = (await res.json()) as {
    error?: { message?: string; code?: string };
    choices?: Array<{
      message?: {
        content?: string | null;
        tool_calls?: Array<{
          id?: string;
          function?: { name: string; arguments?: string };
        }>;
      };
    }>;
  };

  // Auto-discover an enabled tool-calling model on this Groq account if the requested model isn't enabled
  if (
    provider === "groq" &&
    config.apiKey &&
    !res.ok &&
    (res.status === 404 ||
      data.error?.code === "model_not_found" ||
      (data.error?.message ?? "").toLowerCase().includes("does not exist"))
  ) {
    const discovered = await discoverGroqToolModel(config.apiKey);
    if (discovered && discovered !== model) {
      model = discovered;
      res = await sendRequest(model);
      data = (await res.json()) as typeof data;
    }
  }

  if (!res.ok) {
    throw new Error(data.error?.message || `${provider} API error (${res.status})`);
  }

  const choiceMsg = data.choices?.[0]?.message;
  const toolCalls: ToolCallRequest[] = [];

  for (const [idx, tc] of (choiceMsg?.tool_calls ?? []).entries()) {
    if (!tc.function?.name) continue;
    let parsedArgs: Record<string, unknown> = {};
    if (tc.function.arguments) {
      try {
        parsedArgs = JSON.parse(tc.function.arguments) as Record<string, unknown>;
      } catch {
        parsedArgs = {};
      }
    }
    toolCalls.push({
      id: tc.id || `oai_call_${Date.now()}_${idx}`,
      name: tc.function.name,
      arguments: parsedArgs,
    });
  }

  return {
    text: (choiceMsg?.content ?? "").trim(),
    toolCalls,
    modelUsed: model,
    providerUsed: provider,
  };
}

async function callAnthropic(
  config: ProviderConfig,
  systemPrompt: string,
  messages: AgentTurnMessage[],
  tools: ToolSchema[]
): Promise<LlmStepResponse> {
  if (!config.apiKey) throw new Error("Anthropic API key is required.");
  const model = config.model || DEFAULT_MODELS.anthropic;

  const wireMessages: Array<{ role: "user" | "assistant"; content: unknown }> = [];

  for (const msg of messages) {
    if (msg.role === "user") {
      wireMessages.push({ role: "user", content: msg.content });
    } else if (msg.role === "assistant") {
      const blocks: Array<Record<string, unknown>> = [];
      if (msg.content) blocks.push({ type: "text", text: msg.content });
      for (const tc of msg.toolCalls ?? []) {
        blocks.push({
          type: "tool_use",
          id: tc.id,
          name: tc.name,
          input: tc.arguments,
        });
      }
      wireMessages.push({ role: "assistant", content: blocks });
    } else if (msg.role === "tool") {
      const prev = wireMessages[wireMessages.length - 1];
      const resultBlock = {
        type: "tool_result",
        tool_use_id: msg.toolCallId || "tool_0",
        content: msg.content,
      };
      if (prev && prev.role === "user" && Array.isArray(prev.content)) {
        (prev.content as Array<Record<string, unknown>>).push(resultBlock);
      } else {
        wireMessages.push({ role: "user", content: [resultBlock] });
      }
    }
  }

  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": config.apiKey,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model,
      max_tokens: 1024,
      temperature: 0.2,
      system: systemPrompt,
      messages: wireMessages,
      tools: tools.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.parameters,
      })),
    }),
  });

  const data = (await res.json()) as {
    error?: { message?: string };
    content?: Array<{
      type: string;
      text?: string;
      id?: string;
      name?: string;
      input?: Record<string, unknown>;
    }>;
  };

  if (!res.ok) {
    throw new Error(data.error?.message || `Anthropic API error (${res.status})`);
  }

  const textParts: string[] = [];
  const toolCalls: ToolCallRequest[] = [];

  for (const block of data.content ?? []) {
    if (block.type === "text" && block.text) textParts.push(block.text);
    if (block.type === "tool_use" && block.name) {
      toolCalls.push({
        id: block.id || `ant_call_${Date.now()}`,
        name: block.name,
        arguments: block.input ?? {},
      });
    }
  }

  return {
    text: textParts.join("\n").trim(),
    toolCalls,
    modelUsed: model,
    providerUsed: "anthropic",
  };
}

export async function callRealLlm(
  config: ProviderConfig,
  systemPrompt: string,
  messages: AgentTurnMessage[],
  tools: ToolSchema[]
): Promise<LlmStepResponse> {
  if (config.provider === "gemini") {
    return callGemini(config, systemPrompt, messages, tools);
  }
  if (config.provider === "anthropic") {
    return callAnthropic(config, systemPrompt, messages, tools);
  }
  return callOpenAiCompatible(config, systemPrompt, messages, tools);
}
