// Chrome's offscreen document: the background service worker has no DOM, so
// it opens this page only to empty the clipboard, then closes it.
import { emptyClipboard } from "../shared/clipboard.ts";

chrome.runtime.onMessage.addListener((msg: unknown, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  const m = msg as { target?: string; type?: string };
  if (m?.target !== "offscreen" || m.type !== "emptyClipboard") return false;
  sendResponse(emptyClipboard());
  return false;
});
