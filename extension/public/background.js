chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    return false;
  }
  if (message?.type === "native") {
    chrome.runtime.sendNativeMessage("com.averixor.secure_generator", message.payload, (response) => {
      sendResponse(response ?? { ok: false, error: chrome.runtime.lastError?.message ?? "native_failed" });
    });
    return true;
  }
  if (message?.type === "activeDomain") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const url = tabs[0]?.url;
      try {
        sendResponse({ domain: url ? new URL(url).hostname : "" });
      } catch {
        sendResponse({ domain: "" });
      }
    });
    return true;
  }
  return false;
});
