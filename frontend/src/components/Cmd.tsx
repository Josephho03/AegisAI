import { Copy } from "lucide-react";
import { useToast } from "./ui";

/** A command to run somewhere else, with a button that copies it. */
export function Cmd({ text }: { text: string }) {
  const toast = useToast();
  return <div className="cmd"><code>{text}</code><button type="button" className="btn ghost icon sm" aria-label="Copy command" onClick={() => void navigator.clipboard.writeText(text).then(() => toast("Copied."), () => toast("The browser blocked copying. Select the text instead.", true))}><Copy size={15} /></button></div>;
}
