import createClient, { type Client, type Middleware } from "openapi-fetch";
import type { paths } from "./schema";

export type AegisClient = Client<paths>;

export interface AegisClientOptions {
  baseUrl?: string;
  getAccessToken: () => string | null | Promise<string | null>;
  refreshAccessToken?: () => Promise<string | null>;
  onUnauthorized?: () => void;
  fetch?: typeof globalThis.fetch;
}

export function createAegisClient(options: AegisClientOptions): AegisClient {
  const client = createClient<paths>({
    baseUrl: options.baseUrl ?? "",
    fetch: options.fetch,
  });

  let inflightRefresh: Promise<string | null> | null = null;

  const runRefresh = async (): Promise<string | null> => {
    if (!options.refreshAccessToken) {
      return null;
    }
    if (!inflightRefresh) {
      inflightRefresh = options.refreshAccessToken().finally(() => {
        inflightRefresh = null;
      });
    }
    return inflightRefresh;
  };

  const authMiddleware: Middleware = {
    async onRequest({ request }) {
      const token = await options.getAccessToken();
      if (token) {
        request.headers.set("Authorization", `Bearer ${token}`);
      }
      return request;
    },
    async onResponse({ request, response }) {
      if (response.status !== 401 || request.headers.get("X-Aegis-Retried") === "1") {
        if (response.status === 401 && options.onUnauthorized) {
          options.onUnauthorized();
        }
        return response;
      }

      const newToken = await runRefresh();
      if (!newToken) {
        if (options.onUnauthorized) {
          options.onUnauthorized();
        }
        return response;
      }

      const retryRequest = new Request(request);
      retryRequest.headers.set("Authorization", `Bearer ${newToken}`);
      retryRequest.headers.set("X-Aegis-Retried", "1");
      const fetchFn = options.fetch ?? globalThis.fetch;
      return fetchFn(retryRequest);
    },
  };

  client.use(authMiddleware);
  return client;
}
