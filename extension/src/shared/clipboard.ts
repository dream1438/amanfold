/**
 * Empty the clipboard from a page that has no focus (the background page in
 * Firefox and Safari, the offscreen document in Chrome), where
 * `navigator.clipboard` is refused. A `copy` command whose handler sets the
 * text works there with the `clipboardWrite` permission.
 */
export function emptyClipboard(): boolean {
  const onCopy = (e: ClipboardEvent) => {
    e.clipboardData?.setData("text/plain", "");
    e.preventDefault();
  };
  document.addEventListener("copy", onCopy);
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    document.removeEventListener("copy", onCopy);
  }
}
