"use client";

import { useEffect, useRef, useState } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { aegisQueryKeys } from "@aegis/api-client";
import { getApiBaseUrl, refreshStoredSession } from "./api";
import { getStoredSession } from "./auth";

export type LiveEventType =
  | "agent.heartbeat"
  | "agent.enrolled"
  | "agent.revoked"
  | "scan.status_changed"
  | "scan.completed"
  | "remediation.updated"
  | "stream.resync"
  | "keepalive"
  | string;

export interface SseEventPayload {
  org_id?: string;
  agent_id?: string | null;
  host_group_id?: string | null;
  resource_id?: string | null;
  status?: string;
  occurred_at?: string;
  reason?: string;
}

export interface ParsedSseMessage {
  id?: string;
  event: LiveEventType;
  data: SseEventPayload | null;
  rawData: string;
}

export type SseConnectionState =
  | "idle"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "error";

export interface SseParserState {
  buffer: string;
}

export function createSseParserState(): SseParserState {
  return { buffer: "" };
}

export function feedSseChunk(
  state: SseParserState,
  chunk: string,
): ParsedSseMessage[] {
  state.buffer += chunk.replace(/\r\n/g, "\n");
  const messages: ParsedSseMessage[] = [];

  let splitIdx = state.buffer.indexOf("\n\n");
  while (splitIdx !== -1) {
    const rawBlock = state.buffer.slice(0, splitIdx);
    state.buffer = state.buffer.slice(splitIdx + 2);

    const parsed = parseSseBlock(rawBlock);
    if (parsed) {
      messages.push(parsed);
    }

    splitIdx = state.buffer.indexOf("\n\n");
  }

  return messages;
}

function parseSseBlock(block: string): ParsedSseMessage | null {
  const lines = block.split("\n");
  let id: string | undefined;
  let event: string = "message";
  const dataLines: string[] = [];
  let sawCommentKeepalive = false;

  for (const line of lines) {
    if (line.startsWith(":")) {
      if (line.slice(1).trim() === "keepalive") {
        sawCommentKeepalive = true;
      }
      continue;
    }
    const colonIdx = line.indexOf(":");
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    const rawValue = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
    const value = rawValue.startsWith(" ") ? rawValue.slice(1) : rawValue;

    if (field === "id") {
      id = value;
    } else if (field === "event") {
      event = value;
    } else if (field === "data") {
      dataLines.push(value);
    }
  }

  if (dataLines.length === 0) {
    if (sawCommentKeepalive) {
      return {
        event: "keepalive",
        data: null,
        rawData: "",
      };
    }
    return null;
  }

  const rawData = dataLines.join("\n");
  let data: SseEventPayload | null = null;
  try {
    data = JSON.parse(rawData) as SseEventPayload;
  } catch {
    data = null;
  }

  return {
    id,
    event,
    data,
    rawData,
  };
}

export function invalidateQueriesForSseEvent(
  queryClient: QueryClient,
  message: ParsedSseMessage,
): void {
  switch (message.event) {
    case "keepalive":
      return;
    case "agent.heartbeat":
      void queryClient.invalidateQueries({ queryKey: ["aegis", "agents"] });
      return;
    case "agent.enrolled":
      void queryClient.invalidateQueries({ queryKey: ["aegis", "agents"] });
      void queryClient.invalidateQueries({ queryKey: aegisQueryKeys.enrollmentTokens });
      return;
    case "agent.revoked":
      void queryClient.invalidateQueries({ queryKey: ["aegis", "agents"] });
      void queryClient.invalidateQueries({ queryKey: ["aegis", "audit-logs"] });
      return;
    case "scan.status_changed":
      void queryClient.invalidateQueries({ queryKey: ["aegis", "scans"] });
      return;
    case "scan.completed":
      void queryClient.invalidateQueries({ queryKey: ["aegis", "scans"] });
      void queryClient.invalidateQueries({ queryKey: ["aegis", "agents"] });
      void queryClient.invalidateQueries({
        queryKey: ["aegis", "compliance-history"],
      });
      void queryClient.invalidateQueries({
        queryKey: ["aegis", "compliance-findings"],
      });
      void queryClient.invalidateQueries({
        queryKey: ["aegis", "vulnerability-findings"],
      });
      return;
    case "remediation.updated":
      void queryClient.invalidateQueries({ queryKey: ["aegis", "remediations"] });
      void queryClient.invalidateQueries({ queryKey: ["aegis", "audit-logs"] });
      return;
    case "stream.resync":
      void queryClient.invalidateQueries({ queryKey: ["aegis"] });
      return;
    default:
      return;
  }
}

export interface UseLiveEventsOptions {
  enabled: boolean;
  accessToken: string | null;
  fetchImpl?: typeof globalThis.fetch;
  onRefreshToken?: () => Promise<string | null>;
}

export interface LiveEventsState {
  connectionState: SseConnectionState;
  recentEvents: ParsedSseMessage[];
  lastEventAt: string | null;
}

export function useLiveEvents({
  enabled,
  accessToken,
  fetchImpl,
  onRefreshToken,
}: UseLiveEventsOptions): LiveEventsState {
  const queryClient = useQueryClient();
  const [streamState, setStreamState] = useState<SseConnectionState>("idle");
  const [recentEvents, setRecentEvents] = useState<ParsedSseMessage[]>([]);
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);

  const onRefreshRef = useRef(onRefreshToken);
  useEffect(() => {
    onRefreshRef.current = onRefreshToken;
  }, [onRefreshToken]);

  useEffect(() => {
    if (!enabled || !accessToken) {
      return;
    }

    const abortController = new AbortController();
    let reconnectAttempt = 0;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let activeToken: string | null = accessToken;

    const scheduleReconnect = (delayMs?: number) => {
      if (abortController.signal.aborted) {
        return;
      }
      const backoff =
        delayMs ?? Math.min(15_000, 1_000 * Math.pow(2, reconnectAttempt));
      reconnectAttempt = Math.min(reconnectAttempt + 1, 5);
      setStreamState("reconnecting");
      reconnectTimer = setTimeout(() => {
        void connect();
      }, backoff);
    };

    const connect = async () => {
      if (abortController.signal.aborted) {
        return;
      }
      const tokenToUse = activeToken ?? getStoredSession()?.access_token ?? null;
      if (!tokenToUse) {
        setStreamState("idle");
        return;
      }

      setStreamState(reconnectAttempt > 0 ? "reconnecting" : "connecting");

      try {
        const fetchFn = fetchImpl ?? globalThis.fetch;
        const url = `${getApiBaseUrl()}/api/v1/events/stream`;
        const response = await fetchFn(url, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${tokenToUse}`,
            Accept: "text/event-stream",
            "Cache-Control": "no-cache",
          },
          signal: abortController.signal,
        });

        if (response.status === 401) {
          const refreshFn =
            onRefreshRef.current ??
            (async () => (await refreshStoredSession(fetchImpl))?.access_token ?? null);
          const refreshed = await refreshFn();
          if (refreshed && !abortController.signal.aborted) {
            activeToken = refreshed;
            reconnectAttempt = 0;
            scheduleReconnect(100);
            return;
          }
          setStreamState("error");
          return;
        }

        if (!response.ok || !response.body) {
          scheduleReconnect();
          return;
        }

        reconnectAttempt = 0;
        setStreamState("connected");

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        const parser = createSseParserState();

        while (!abortController.signal.aborted) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          const text = decoder.decode(value, { stream: true });
          const messages = feedSseChunk(parser, text);
          for (const msg of messages) {
            setLastEventAt(new Date().toISOString());
            if (msg.event !== "keepalive") {
              invalidateQueriesForSseEvent(queryClient, msg);
              setRecentEvents((prev) => [msg, ...prev].slice(0, 25));
            }
          }
        }

        if (!abortController.signal.aborted) {
          scheduleReconnect();
        }
      } catch (err) {
        if (abortController.signal.aborted) {
          return;
        }
        if (err instanceof DOMException && err.name === "AbortError") {
          return;
        }
        scheduleReconnect();
      }
    };

    const startTimer = setTimeout(() => {
      void connect();
    }, 0);

    return () => {
      clearTimeout(startTimer);
      abortController.abort();
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
      }
    };
  }, [enabled, accessToken, fetchImpl, queryClient]);

  const connectionState: SseConnectionState =
    !enabled || !accessToken ? "idle" : streamState;

  return {
    connectionState,
    recentEvents,
    lastEventAt,
  };
}
