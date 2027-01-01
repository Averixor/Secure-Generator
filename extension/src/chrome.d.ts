declare const chrome: {
  storage: {
    local: {
      get(keys?: string | string[] | Record<string, unknown>): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
    };
  };
  runtime: {
    sendMessage(message: unknown): Promise<any>;
    sendNativeMessage(application: string, message: unknown, callback: (response: any) => void): void;
    lastError?: { message?: string };
    onMessage: {
      addListener(callback: (message: any, sender: unknown, sendResponse: (response?: unknown) => void) => boolean | void): void;
    };
  };
  tabs: {
    query(queryInfo: { active: boolean; currentWindow: boolean }, callback: (tabs: { url?: string }[]) => void): void;
  };
  permissions: {
    request(permissions: { permissions: string[] }): Promise<boolean>;
  };
};
