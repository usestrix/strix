import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Check, LoaderCircle, Play } from "lucide-react";
import { cancelStep, connectModel, launch, setupDefaults, signIn, useStore, type Defaults, type SetupState } from "./store";

const MODELS = [
  ["Bedrock", "bedrock/", "AWS model ID, for example bedrock/us.anthropic.claude-…"],
  ["Anthropic", "anthropic/", "Model name after the slash"],
  ["OpenAI", "openai/", "Model name after the slash"],
  ["ChatGPT", "chatgpt/", "Runs on your ChatGPT plan, no API key needed"],
  ["OpenRouter", "openrouter/", "Vendor and model after the slash"],
  ["Ollama", "ollama/", "Local model; set the API address, usually http://localhost:11434"],
];
const MODES: [string, string][] = [
  ["quick", "Fast check of the most likely problems"],
  ["standard", "Balanced depth for routine tests"],
  ["deep", "Everything, takes the longest"],
];
const SECTIONS: [string, string][] = [
  ["Application", "What it does and who uses it"],
  ["Roles and tenants", "Which roles exist, who may see whose data"],
  ["Critical flows", "Login, checkout, export, …"],
  ["Business rules", "What must never be possible"],
  ["Worst outcomes", "What would hurt most"],
  ["Known issues", "What to recheck or leave out"],
  ["Constraints", "Test times, accounts, things not to touch"],
];
const provider = (model: string) => (model.includes("/") ? model.trim().split("/")[0] : "");
const lines = (text: string) => text.split("\n").map((line) => line.trim()).filter(Boolean);

type Phase = SetupState["phase"];

function Step({ number, title, done, children }: { number: number; title: string; done: boolean; children: ReactNode }) {
  return (
    <section className="panel step" aria-labelledby={`step-${number}`}>
      <header>
        <span className="step-mark" data-done={done}>{done ? <Check role="img" aria-label="Done" /> : number}</span>
        <h2 id={`step-${number}`}>{title}</h2>
      </header>
      <div className="step-body">{children}</div>
    </section>
  );
}

function Form({ setup, defaults }: { setup: SetupState; defaults: Defaults }) {
  const [model, setModel] = useState(defaults.model);
  const [key, setKey] = useState("");
  const [base, setBase] = useState(defaults.api_base);
  const [profile, setProfile] = useState(defaults.aws_profile);
  const [region, setRegion] = useState(defaults.aws_region);
  const [targets, setTargets] = useState(defaults.targets.join("\n"));
  const [hardScope, setHardScope] = useState(defaults.hard_scope);
  const [allow, setAllow] = useState(defaults.scope_allow.join("\n"));
  const [passage, setPassage] = useState(defaults.scope_passage.join("\n"));
  const [brief, setBrief] = useState(defaults.brief);
  const [mode, setMode] = useState(defaults.scan_mode);
  const [budget, setBudget] = useState(defaults.max_budget_usd?.toString() ?? "");
  const [problem, setProblem] = useState("");
  const [problemAt, setProblemAt] = useState<Phase>("connecting");
  const testButton = useRef<HTMLButtonElement>(null);
  /** Provider the key was typed for, and the key a running test uses. */
  const keyFor = useRef("");
  const tested = useRef("");
  const briefField = useRef<HTMLTextAreaElement>(null);

  const bedrock = model.trim().startsWith("bedrock/");
  const { verified, phase } = setup;
  const idle = phase === "idle";
  const connecting = phase === "connecting";
  const signingIn = phase === "signing_in";
  const chatgpt = model.trim().startsWith("chatgpt/");
  const service = chatgpt ? "chatgpt" : bedrock && defaults.aws_profiles.some(({ name, sso }) => sso && name === profile.trim()) ? "aws" : "";
  const typedKey = chatgpt ? "" : key;
  const serviceName = chatgpt ? "ChatGPT" : "AWS";
  const launching = phase === "launching";
  // A key typed after the test has not been tested, so it counts as a change.
  const ready = !!verified && !typedKey && verified.model === model.trim() && verified.api_base === (chatgpt ? "" : base.trim())
    && (!bedrock || (verified.aws_profile === profile.trim() && verified.aws_region === region.trim()));
  const wanted = lines(targets);
  const budgetValid = !budget.trim() || Number(budget) > 0;
  const missing = [
    !ready && "test the model",
    !wanted.length && "add a target",
    !budgetValid && "correct the budget",
  ].filter(Boolean);
  const failure = (step: Phase) => {
    const text = problemAt === step && problem ? problem : idle && setup.failed_step === step ? setup.error : "";
    return text && <p className="error" role="alert">{text}</p>;
  };

  // The server keeps the key once a test has passed. Until then it stays here to be corrected.
  useEffect(() => {
    if (setup.phase !== "idle") return;
    if (setup.verified && tested.current) setKey((current) => (current === tested.current ? "" : current));
    tested.current = "";
  }, [setup]);

  const attempt = (step: Phase, action: Promise<unknown>) => {
    setProblem("");
    setProblemAt(step);
    return action.catch((reason: Error) => setProblem(reason.message));
  };
  const test = (event: FormEvent) => {
    event.preventDefault();
    if (!idle || !model.trim()) return;
    if (typedKey && keyFor.current && keyFor.current !== provider(model)) {
      setKey("");
      setProblemAt("connecting");
      setProblem(`The key was typed for ${keyFor.current}. Enter the one for ${provider(model) || "this model"}.`);
      return;
    }
    void attempt("connecting", connectModel({
      model, api_key: typedKey, api_base: chatgpt ? "" : base,
      aws_profile: bedrock ? profile : "", aws_region: bedrock ? region : "",
    }).then(() => { tested.current = typedKey; }));
  };
  const start = () => {
    if (!idle || missing.length) return;
    void attempt("launching", launch({
      targets: wanted,
      hard_scope: hardScope,
      scope_allow: lines(allow),
      scope_passage: lines(passage),
      brief: defaults.long_brief && !brief.trim() ? null : brief,
      scan_mode: mode,
      max_budget_usd: budget.trim() ? Number(budget) : null,
    }));
  };
  const addSection = (title: string) => {
    setBrief((current) => `${current.trimEnd()}${current.trim() ? "\n\n" : ""}## ${title}\n`);
    setTimeout(() => {
      const field = briefField.current;
      field?.focus();
      field?.setSelectionRange(field.value.length, field.value.length);
    });
  };

  return (
    <main className="setup">
      <div className="steps">
        <Step number={1} title="Model" done={ready}>
          <form onSubmit={test}>
            <fieldset disabled={launching}>
              <div className="actions">
                {MODELS.map(([name, prefix]) => (
                  <button key={name} type="button" className="chip" aria-pressed={model.startsWith(prefix)} onClick={() => {
                    if (!model.startsWith(prefix)) {
                      // Neither may reach another provider.
                      setModel(prefix);
                      setKey("");
                      setBase("");
                    }
                    document.getElementById("model")?.focus();
                  }}>{name}</button>
                ))}
              </div>
              <label>Model
                <input id="model" value={model} onChange={(event) => setModel(event.target.value)} placeholder="provider/model" autoComplete="off" spellCheck={false} />
              </label>
              <p className="hint">{MODELS.find(([, prefix]) => model.startsWith(prefix))?.[2] ?? "Any LiteLLM model name"}</p>
              {bedrock && (
                <div className="pair">
                  <label>AWS profile
                    <input value={profile} onChange={(event) => setProfile(event.target.value)} list="aws-profiles" placeholder="From the shell" autoComplete="off" spellCheck={false} />
                    <datalist id="aws-profiles">
                      {defaults.aws_profiles.map(({ name, region: home }) => <option key={name} value={name}>{home}</option>)}
                    </datalist>
                  </label>
                  <label>AWS region
                    <input value={region} onChange={(event) => setRegion(event.target.value)} placeholder={defaults.aws_profiles.find(({ name }) => name === profile)?.region || "eu-central-1"} autoComplete="off" spellCheck={false} />
                  </label>
                </div>
              )}
              {!chatgpt && <div className="pair">
                <label>API key
                  <input type="password" value={key} onChange={(event) => { keyFor.current = provider(model); setKey(event.target.value); }} placeholder={defaults.has_key || verified ? "Keep the current key" : bedrock ? "Not needed with a profile" : "Only sent to this provider"} autoComplete="off" />
                </label>
                <label>API address (optional)
                  <input value={base} onChange={(event) => setBase(event.target.value)} placeholder="Provider default" autoComplete="off" spellCheck={false} />
                </label>
              </div>}
              <p className="hint">Model, key and address are saved in your settings file when the scan starts, like values from the shell.{bedrock && " The AWS profile is not saved."}</p>
            </fieldset>
            <div className="actions">
              {/* Stays in place while a test runs, so the keyboard focus does. */}
              <button ref={testButton} type="submit" className={ready ? "" : "primary"} aria-disabled={!idle} disabled={!model.trim()}>{ready ? "Test again" : "Test the model"}</button>
              {service && (
                <button type="button" aria-disabled={!idle} onClick={() => idle && void attempt("signing_in", signIn(service, profile.trim()))}>
                  {chatgpt && (defaults.chatgpt_signed_in || setup.chatgpt_signed_in) ? "Sign in again" : `Sign in to ${serviceName}`}
                </button>
              )}
              {(connecting || signingIn) && (
                <button type="button" onClick={() => {
                  testButton.current?.focus();
                  void attempt("connecting", cancelStep());
                }}>Cancel</button>
              )}
              <span className={`status ${connecting ? "" : "running"}`} role="status">
                {connecting ? <><LoaderCircle className="spin" aria-hidden="true" /> Asking the model…</> : signingIn ? <><LoaderCircle className="spin" aria-hidden="true" /> Waiting for the sign-in…</> : service && setup.signed_in === service ? "Signed in. Now test the model." : ready && "The model answers."}
              </span>
            </div>
            {setup.sign_in && (
              <div className="sign-in">
                {setup.sign_in.code && <p>Check that the browser shows this code: <strong>{setup.sign_in.code}</strong></p>}
                <p className="hint">If no browser window opened, copy this address into one:</p>
                <code>{setup.sign_in.url}</code>
              </div>
            )}
            {failure("connecting") || failure("signing_in")}
          </form>
        </Step>
        <Step number={2} title="Targets and scope" done={wanted.length > 0}>
          <fieldset disabled={launching}>
            <label>Targets, one per line
              <textarea rows={3} value={targets} onChange={(event) => setTargets(event.target.value)} placeholder={"https://staging.example.com\nhttps://github.com/acme/shop\n/path/to/code"} spellCheck={false} />
            </label>
            <p className="hint">Only test what you are allowed to test.</p>
            <label className="check">
              <input type="checkbox" checked={hardScope} onChange={(event) => setHardScope(event.target.checked)} />
              <span>Enforce the scope <small>Requests to any other host are blocked.</small></span>
            </label>
            {hardScope && (
              <div className="pair">
                <label>Also test these hosts
                  <textarea rows={2} value={allow} onChange={(event) => setAllow(event.target.value)} placeholder="api.example.com" spellCheck={false} />
                </label>
                <label>Reach but never attack
                  <textarea rows={2} value={passage} onChange={(event) => setPassage(event.target.value)} placeholder="login.example.com" spellCheck={false} />
                </label>
              </div>
            )}
          </fieldset>
        </Step>
        <Step number={3} title="Brief (optional)" done={!!brief.trim() || !!defaults.long_brief}>
          <fieldset disabled={launching}>
            <div className="actions">
              {SECTIONS.map(([title, help]) => (
                <button key={title} type="button" className="chip" title={help} disabled={brief.includes(`## ${title}\n`) || (!!defaults.long_brief && !brief)} onClick={() => addSection(title)}>+ {title}</button>
              ))}
            </div>
            <textarea ref={briefField} aria-label="Brief" className="brief" rows={7} value={brief} onChange={(event) => setBrief(event.target.value)} placeholder={defaults.long_brief ? `The brief from the command line (${defaults.long_brief} characters) is used. Type here to replace it.` : "What should the agents know about this application?"} />
            <p className="hint">The model provider reads this. Leave out passwords and keys: pass them with --secret or --auth-profile when you start amberowl.</p>
          </fieldset>
        </Step>
      </div>
      <aside className="panel step launch" aria-label="Start">
        <div className="step-body">
          <fieldset disabled={launching}>
            <div className="modes" role="radiogroup" aria-label="Depth">
              {MODES.map(([name, help]) => (
                <label key={name} className="mode">
                  <input type="radio" name="mode" value={name} checked={mode === name} onChange={() => setMode(name)} />
                  <span>{name} <small>{help}</small></span>
                </label>
              ))}
            </div>
            <label>Budget in US dollars
              <input inputMode="decimal" value={budget} onChange={(event) => setBudget(event.target.value)} placeholder="No limit" aria-invalid={!budgetValid} autoComplete="off" />
            </label>
          </fieldset>
          <button type="button" className="primary start" aria-disabled={!idle} disabled={missing.length > 0} onClick={start}>
            {launching ? <><LoaderCircle className="spin" aria-hidden="true" /> Preparing the scan…</> : <><Play aria-hidden="true" /> Start the scan</>}
          </button>
          {idle && missing.length > 0 && <p className="hint">Still to do: {missing.join(", ")}.</p>}
          {failure("launching")}
        </div>
      </aside>
    </main>
  );
}

export function Setup({ setup }: { setup: SetupState }) {
  const [defaults, setDefaults] = useState<Defaults | null>(null);
  const [problem, setProblem] = useState("");
  const { connection } = useStore();
  const missing = !defaults;
  useEffect(() => {
    if (connection !== "open" || !missing) return;
    setProblem("");
    setupDefaults().then(setDefaults, (reason: Error) => setProblem(reason.message));
  }, [connection, missing]);
  if (problem) return <p className="error empty" role="alert">{problem}</p>;
  return defaults && <Form setup={setup} defaults={defaults} />;
}
