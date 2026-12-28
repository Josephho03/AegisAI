import { CodeXml, Swords } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { CODE } from "../app/demo";
import { keep, kept } from "../utils/keep";
import { Modal } from "./ui";

const SEEN = "aegis-demo-seen";

/** Says what a visitor is looking at, before anything else and for as long as they stay. */
export function DemoBar({ onGuide }: { onGuide: () => void }) {
  const [open, setOpen] = useState(() => kept(SEEN) !== "1"), go = useNavigate();
  const close = () => { keep(SEEN, "1"); setOpen(false); };
  return <><div className="demobar"><b>Recorded demo</b><span className="hide-m">Real answers from the real system, played back in your browser.</span><button className="linkish" onClick={() => setOpen(true)}>What is this?</button><a href={CODE} target="_blank" rel="noreferrer">Code on GitHub</a></div>
    {open && <Modal title="AegisAI, a recorded demo" onClose={close}><p>A security console whose AI can suggest, but never decide. Launch an attack on a small pretend company, watch AegisAI find it, approve the repairs, and see each one checked.</p>
      <ul className="stack s"><li><b>What is real:</b> every event, decision, repair and check happened in the running system. The AI text was written by Qwen3 4B, a small free model on an ordinary processor. It took from seconds to a few minutes per answer. Here it appears at once.</li>
        <li><b>What is not:</b> nothing runs live here. Each attack starts from the same saved state, and only the suggested questions have answers. The company and its people are made up.</li></ul>
      <div className="row" style={{ justifyContent: "flex-end" }}><a className="btn ghost" href={CODE} target="_blank" rel="noreferrer"><CodeXml size={15} aria-hidden />See the code</a><button className="btn" onClick={() => { close(); onGuide(); }}>Take the guided tour</button><button className="btn primary" data-first onClick={() => { close(); void go("/lab"); }}><Swords size={15} aria-hidden />Go to the attack</button></div></Modal>}</>;
}
