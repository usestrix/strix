import { Fragment, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Check, LoaderCircle, Play } from "lucide-react";
import { Accounts, accountsAsked, asSent, type Draft } from "./Accounts";
import { SignInCode } from "./SignIn";
import { Levels, draftOf, Options, optionsAsked, optionsAsSent } from "./Options";
import { cancelStep, checkStart, connectModel, forgetPlan, launch, listModels, planned, retestScan, setupDefaults, signIn, signOut, store, storedScan, useStore, type Defaults, type RetestScan, type SetupState, type StartCheck, type StartQuestion, type StoredScan } from "./store";
import { fill, texts } from "./texts";
import { Folder } from "./Folder";

// A name without a provider stands for itself: its key must not reach a named one.
const provider = (model: string) => model.trim().split("/")[0];
const prefixOf = (model: string) => texts.providers.find(({ prefix }) => model.startsWith(prefix))?.prefix ?? "";
const lines = (text: string) => text.split("\n").map((line) => line.trim()).filter(Boolean);

type Phase = SetupState["phase"];

function Seconds() {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => setSeconds((current) => current + 1), 1000);
    return () => clearInterval(timer);
  }, []);
  return <span aria-hidden="true">{seconds} s</span>;
}

/** What the model was asked and what came back. */
function Exchange({ test, running }: { test: NonNullable<SetupState["test"]>; running: boolean }) {
  return (
    <dl className="exchange">
      <dt>{texts.start.asked}</dt>
      <dd>{test.question} <small>{test.model}</small></dd>
      <dt>{texts.start.answer}</dt>
      <dd>{running ? <Seconds /> : test.answer === undefined ? texts.start.no_answer : <>{test.answer || texts.start.no_text} <small>{fill(texts.start.after, { seconds: test.seconds ?? 0 })}</small></>}</dd>
    </dl>
  );
}

function Offered({ aws_region, models, model, onChoose }: NonNullable<SetupState["offered"]> & { model: string; onChoose: (id: string) => void }) {
  const groups = [[texts.start.with_tools, true], [texts.start.without_tools, false]] as const;
  return (
    <>
      <label>{fill(texts.start.models_in, { region: aws_region })}
        <select value={models.some(({ id }) => id === model) ? model : ""} onChange={(event) => onChoose(event.target.value)}>
          <option value="" disabled>{models.length ? fill(texts.start.choose_model, { count: models.length }) : texts.start.no_models}</option>
          {groups.map(([title, tools]) => {
            const group = models.filter((item) => item.tools === tools);
            return group.length > 0 && (
              <optgroup key={title} label={title}>
                {group.map(({ id, name }) => <option key={id} value={id}>{name} ({id.slice("bedrock/".length)})</option>)}
              </optgroup>
            );
          })}
        </select>
      </label>
      <p className="hint">{texts.start.models_hint}</p>
    </>
  );
}

function Step({ number, title, done, children }: { number: number; title: string; done: boolean; children: ReactNode }) {
  return (
    <section className="panel step" aria-labelledby={`step-${number}`}>
      <header>
        <span className="step-mark" data-done={done}>{done ? <Check role="img" aria-label={texts.start.done} /> : number}</span>
        <h2 id={`step-${number}`}>{title}</h2>
      </header>
      <div className="step-body">{children}</div>
    </section>
  );
}

const SHOWN_FINDINGS = 6;

/** Everything a stored scan leads to. Its folder may hold a record that someone else made. */
function Stored({ stored, onLeave }: { stored: StoredScan; onLeave?: () => void }) {
  const rows: [string, string[]][] = [
    ["Targets", stored.targets],
    ["Folders of this computer", stored.folders],
    ["Files", stored.files],
    ["Test accounts from", stored.accounts],
    ["Secrets from", stored.secrets],
    ["Scope", stored.hard_scope ? ["Enforced", ...stored.scope_allow.map((host) => `Also test ${host}`), ...stored.scope_passage.map((host) => `${texts.start.passage} ${host}`)] : ["Not enforced"]],
    ["Rate limit", stored.rate_limit ? [`${stored.rate_limit} requests per second`] : []],
    ["Depth", [stored.scan_mode]],
    ["Brief", [stored.brief]],
  ];
  return (
    <>
      <dl className="exchange">
        {rows.filter(([, values]) => values.some(Boolean)).map(([title, values]) => (
          <Fragment key={title}><dt>{title}</dt><dd>{values.map((value, index) => <div key={index}>{value}</div>)}</dd></Fragment>
        ))}
      </dl>
      <p className="hint">The agents get this again and go on where they stopped.</p>
      {onLeave && <div className="actions"><button type="button" onClick={onLeave}>Set up a new scan instead</button></div>}
    </>
  );
}

/** The findings that are tested again. Their texts are part of what the agents are told. */
function Retest({ retest, onLeave }: { retest: RetestScan; onLeave?: () => void }) {
  const row = ({ id, title, severity, method, endpoint, target, cwe, cve }: RetestScan["findings"][number]) => (
    <li key={id}>{title} <small className="severity">{severity}</small><small>{[id, method, endpoint, target, cwe, cve].filter(Boolean).join(" · ")}</small></li>
  );
  const again = [retest.had_accounts && "test accounts", retest.had_secrets && "secrets"].filter(Boolean).join(" and ");
  return (
    <section className="panel step retest-note" aria-label="Re-test">
      <div className="step-body">
        <p><strong>Re-test of {retest.name}</strong></p>
        <p className="hint">The agents get {retest.findings.length === 1 ? "this finding" : `these ${retest.findings.length} findings`} with the full report and check what is still there. Targets, scope and rate limit come from that scan and can be changed below.{retest.has_checks && " The basic checks of that scan run again and are compared."}</p>
        <ul>{retest.findings.slice(0, SHOWN_FINDINGS).map(row)}</ul>
        {retest.findings.length > SHOWN_FINDINGS && <details><summary>{retest.findings.length - SHOWN_FINDINGS} more</summary><ul>{retest.findings.slice(SHOWN_FINDINGS).map(row)}</ul></details>}
        {again && <p className="hint">The earlier scan used {again}. Enter them again below if a finding needs them.</p>}
        {onLeave && <div className="actions"><button type="button" onClick={onLeave}>Set up a new scan instead</button></div>}
      </div>
    </section>
  );
}

/** The server says what is still missing. */
function useStartCheck(question: StartQuestion, verified: string) {
  const { connection } = useStore();
  const [last, setLast] = useState<{ check?: StartCheck; verified: string; problem: string }>();
  const key = JSON.stringify([question, verified]);
  const latest = useRef("");
  latest.current = key;
  const ask = async () => {
    const check = await checkStart(question);
    if (latest.current === key) setLast({ check, verified, problem: "" });
    return check;
  };
  const known = !!last;
  useEffect(() => {
    if (connection !== "open") return;
    const timer = setTimeout(() => {
      ask().catch((reason: Error) => {
        if (latest.current === key && store.connection === "open") setLast((before) => ({ ...before, verified, problem: reason.message }));
      });
    }, known ? 80 : 0);
    return () => clearTimeout(timer);
  }, [key, connection]);
  return { last, ask };
}

function Form({ setup, defaults, stored, retest, onLeave }: { setup: SetupState; defaults: Defaults; stored: StoredScan | null; retest: RetestScan | null; onLeave: () => void }) {
  const folder = useStore().state?.working_dir ?? "";
  // The provider is chosen with a button and stays in front of the field. Empty for any other.
  const [prefix, setPrefix] = useState(() => prefixOf(defaults.model));
  const [rest, setRest] = useState(() => defaults.model.slice(prefixOf(defaults.model).length));
  const model = rest.trim() ? prefix + rest.trim() : "";
  const named = model || prefix;
  const setModel = (name: string) => {
    setPrefix(prefixOf(name));
    setRest(name.slice(prefixOf(name).length));
  };
  const choose = (wanted: string) => {
    // The provider of the whole name that is already there: only its place changes.
    if (!prefix && wanted && model.startsWith(wanted)) setModel(model);
    else if (wanted !== prefix) {
      // Neither may reach another provider.
      setPrefix(wanted);
      setRest("");
      setKey("");
      setBase("");
    }
    document.getElementById("model")?.focus();
  };
  const [key, setKey] = useState("");
  const [base, setBase] = useState(defaults.api_base);
  const [profile, setProfile] = useState(defaults.aws_profile);
  const [region, setRegion] = useState(defaults.aws_region);
  const [targets, setTargets] = useState((retest?.targets.length ? retest : defaults).targets.join("\n"));
  const [hardScope, setHardScope] = useState(defaults.hard_scope || !!retest?.hard_scope);
  const [allow, setAllow] = useState((retest?.hard_scope ? retest : defaults).scope_allow.join("\n"));
  const [passage, setPassage] = useState((retest?.hard_scope ? retest : defaults).scope_passage.join("\n"));
  const [accounts, setAccounts] = useState<Draft[]>([]);
  const [brief, setBrief] = useState(defaults.brief);
  const [options, setOptions] = useState(() => {
    const limits = [defaults.options.rate_limit, retest?.rate_limit].filter((limit) => limit != null);
    return draftOf({ ...defaults.options, rate_limit: limits.length ? Math.min(...limits) : null });
  });
  const [name, setName] = useState("");
  const [mode, setMode] = useState(defaults.scan_mode);
  const again = !retest ? "" : retest.has_checks && defaults.options.check_plan === "new" ? "checks" : "agents";
  const [budget, setBudget] = useState(defaults.max_budget_usd?.toString() ?? "");
  const [problem, setProblem] = useState("");
  const [problemAt, setProblemAt] = useState<Phase>("connecting");
  const testButton = useRef<HTMLButtonElement>(null);
  /** Provider the key was typed for, and the key a running test uses. */
  const keyFor = useRef("");
  const tested = useRef("");
  const forgetting = useRef(false);
  const starting = useRef(false);
  const briefField = useRef<HTMLTextAreaElement>(null);

  const bedrock = named.startsWith("bedrock/");
  const { verified, phase } = setup;
  const idle = phase === "idle";
  const connecting = phase === "connecting";
  const listing = phase === "listing";
  const signingIn = phase === "signing_in";
  const chatgpt = named.startsWith("chatgpt/");
  const service = chatgpt ? "chatgpt" : bedrock && defaults.aws_profiles.some(({ name, sso }) => sso && name === profile.trim()) ? "aws" : "";
  const typedKey = chatgpt ? "" : key;
  const serviceName = chatgpt ? "ChatGPT" : "AWS";
  const launching = phase === "launching";
  const signingOut = phase === "signing_out";
  const inChatgpt = setup.chatgpt_signed_in ?? defaults.chatgpt_signed_in;
  /** Signing out ends what was tested, or else what the fields name. */
  const current = verified ?? { model: named, aws_profile: profile.trim() };
  const leaving = current.model.startsWith("chatgpt/") ? (inChatgpt ? "chatgpt" : "")
    : current.model.startsWith("bedrock/") && defaults.aws_profiles.some(({ name, sso }) => sso && name === current.aws_profile) ? "aws"
    : verified || setup.has_key ? "key" : "";
  const connection = {
    model: model.trim(), api_base: chatgpt ? "" : base.trim(),
    aws_profile: bedrock ? profile.trim() : "", aws_region: bedrock ? region.trim() : "",
  };
  const { offered } = setup;
  // A blank region means the one of the profile, for the list and for the scan.
  const choices = bedrock && offered?.aws_profile === connection.aws_profile
    && (!connection.aws_region || offered.aws_region === connection.aws_region) ? offered : null;
  const wanted = lines(targets);
  const { last, ask } = useStartCheck({
    connection, key_typed: !!typedKey, budget, stored: !!stored, spent: stored?.spent ?? 0,
    targets: wanted.length ? [wanted[0]] : [], accounts: accountsAsked(accounts), ...optionsAsked(options),
  }, JSON.stringify(verified));
  const check = last?.check;
  // Right after a test, before the answer: the fields are the ones that were tested.
  const ready = !!verified && (last?.verified === JSON.stringify(verified) ? !!check?.tested : true);
  const missing = check?.missing ?? [];
  const accountProblems = check?.accounts.length === accounts.length ? check.accounts : [];
  // A result belongs to the model it was asked for, not to one entered since.
  const testIsCurrent = connecting || setup.test?.model === connection.model;
  const failure = (step: Phase) => {
    const failed = idle && setup.failed_step === step && (step !== "connecting" || testIsCurrent);
    const text = problemAt === step && problem ? problem : failed ? setup.error : "";
    return text && <p className="error" role="alert">{text}</p>;
  };

  // The server keeps the key once a test has passed. Until then it stays here to be corrected.
  useEffect(() => {
    if (setup.phase !== "idle") return;
    // Read now: React may run the update below only after the reset.
    const passed = tested.current;
    tested.current = "";
    if (setup.test?.answer !== undefined && passed) setKey((current) => (current === passed ? "" : current));
    if (forgetting.current && setup.failed_step !== "signing_out") {
      setModel("");
      setBase("");
    }
    forgetting.current = false;
  }, [setup]);

  const attempt = (step: Phase, action: Promise<unknown>) => {
    setProblem("");
    setProblemAt(step);
    return action.catch((reason: Error) => setProblem(reason.message));
  };
  const keyIsForAnother = (step: Phase) => {
    if (typedKey && keyFor.current && keyFor.current !== provider(named)) {
      setKey("");
      setProblemAt(step);
      setProblem(fill(texts.start.key_for_other, { other: keyFor.current, wanted: provider(model) || texts.start.this_model }));
      return true;
    }
    return false;
  };
  const test = (event: FormEvent) => {
    event.preventDefault();
    if (!idle || !model.trim() || keyIsForAnother("connecting")) return;
    void attempt("connecting", connectModel({ ...connection, api_key: typedKey }).then(() => { tested.current = typedKey; }));
  };
  const list = () => {
    if (!idle || keyIsForAnother("listing")) return;
    void attempt("listing", listModels({ ...connection, model: named, api_key: typedKey }));
  };
  const leave = () => {
    if (!idle || !leaving) return;
    const question = {
      aws: texts.start.ask_sign_out_aws,
      chatgpt: texts.start.ask_sign_out_chatgpt,
      key: texts.start.ask_forget,
    }[leaving];
    if (!confirm(question)) return;
    setKey("");
    // The button can go away or change its meaning.
    document.getElementById("model")?.focus();
    void attempt("signing_out", signOut(leaving, current.aws_profile).then(() => { forgetting.current = leaving === "key"; }));
  };
  const useTested = () => {
    if (!verified) return;
    setModel(verified.model);
    setBase(verified.api_base);
    setProfile(verified.aws_profile);
    setRegion(verified.aws_region);
    setKey("");
    document.getElementById("model")?.focus();
  };
  const start = () => {
    if (!idle || !check || missing.length || !verified || starting.current) return;
    starting.current = true;
    const max_budget_usd = budget.trim() ? Number(budget) : null;
    const scan = stored ? { folder: stored.folder, connection: verified, resume: stored.name, max_budget_usd } : {
      folder: retest?.folder ?? folder,
      retest: retest?.name ?? "",
      retest_digest: retest?.digest ?? "",
      ...optionsAsSent(options, defaults.options, mode, again),
      connection: verified,
      name: name.trim(),
      targets: wanted,
      hard_scope: hardScope,
      scope_allow: lines(allow),
      scope_passage: lines(passage),
      auth_profiles: asSent(accounts),
      brief: defaults.long_brief && !brief.trim() ? null : brief,
      scan_mode: mode,
      max_budget_usd,
    };
    // Asked again, because the last answer can be older than the last key press.
    void attempt("launching", ask().then((now) => (now.missing.length ? undefined : launch(scan)))).finally(() => { starting.current = false; });
  };
  /** Back to what the command line gave. The model and what was typed below stay. */
  const leaveRetest = () => {
    setTargets(defaults.targets.join("\n"));
    setHardScope(defaults.hard_scope);
    setAllow(defaults.scope_allow.join("\n"));
    setPassage(defaults.scope_passage.join("\n"));
    setOptions((current) => ({ ...current, rate: draftOf(defaults.options).rate }));
    onLeave();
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
    <main className="setup" onInput={() => { store.typed = true; }}>
      <div className="steps">
        <Folder locked={!idle || !!stored || !!retest} />
        {retest && <Retest retest={retest} onLeave={launching ? undefined : leaveRetest} />}
        <div className="large">
        <Step number={1} title={texts.start.model_step} done={ready}>
          {verified && (
            <div className="tested" data-current={ready}>
              <Check aria-hidden="true" />
              <p>
                <span>{ready ? texts.start.tested : texts.start.last_tested}</span>
                <strong>{verified.model}</strong>
                {[verified.aws_profile && fill(texts.start.profile_named, { name: verified.aws_profile }), verified.aws_region, verified.api_base].filter(Boolean).join(" · ")}
              </p>
              {!ready && <button type="button" disabled={!idle} onClick={useTested}>{texts.start.use_tested}</button>}
            </div>
          )}
          {verified && !ready && <p className="hint">{texts.start.differs}</p>}
          <form onSubmit={test}>
            <fieldset disabled={launching}>
              <div className="actions">
                {[...texts.providers, { name: texts.start.other_provider, prefix: "" }].map(({ name, prefix: wanted }) => (
                  <button key={name} type="button" className="chip" aria-pressed={wanted === prefix} onClick={() => choose(wanted)}>{name}</button>
                ))}
              </div>
              <label>{texts.start.model}
                <span className="prefixed">
                  {prefix && <span aria-hidden="true">{prefix}</span>}
                  <input id="model" value={rest} aria-label={prefix ? fill(texts.start.model_after, { prefix }) : undefined} onChange={({ target: { value }, nativeEvent }) => {
                    // A whole name that is pasted already brings it along.
                    const pasted = (nativeEvent as InputEvent).inputType === "insertFromPaste";
                    setRest(pasted && prefix && value.trim().startsWith(prefix) ? value.trim().slice(prefix.length) : value);
                  }} placeholder={prefix ? "" : texts.start.model_example} autoComplete="off" spellCheck={false} />
                </span>
              </label>
              <p className="hint">{texts.providers.find((provider) => provider.prefix === prefix)?.hint ?? texts.start.any_model}</p>
              {bedrock && (
                <div className="pair">
                  <label>{texts.start.aws_profile}
                    <input value={profile} onChange={(event) => setProfile(event.target.value)} list="aws-profiles" placeholder={texts.start.from_shell} autoComplete="off" spellCheck={false} />
                    <datalist id="aws-profiles">
                      {defaults.aws_profiles.map(({ name, region: home }) => <option key={name} value={name}>{home}</option>)}
                    </datalist>
                  </label>
                  <label>{texts.start.aws_region}
                    <input value={region} onChange={(event) => setRegion(event.target.value)} placeholder={defaults.aws_profiles.find(({ name }) => name === profile)?.region || texts.start.region_example} autoComplete="off" spellCheck={false} />
                  </label>
                </div>
              )}
              {choices && <Offered {...choices} model={connection.model} onChoose={setModel} />}
              {!chatgpt && <div className="pair">
                <label>{texts.start.key}
                  <input type="password" value={key} onChange={(event) => { keyFor.current = provider(named); setKey(event.target.value); }} placeholder={setup.has_key ? texts.start.keep_key : bedrock ? texts.start.key_not_needed : texts.start.key_private} autoComplete="off" />
                </label>
                <label>{texts.start.address}
                  <input value={base} onChange={(event) => setBase(event.target.value)} placeholder={texts.start.address_default} autoComplete="off" spellCheck={false} />
                </label>
              </div>}
              <p className="hint">{texts.start.saved}{bedrock && ` ${texts.start.aws_not_saved}`}</p>
            </fieldset>
            <div className="actions">
              {/* Stays in place while a test runs, so the keyboard focus does. */}
              <button ref={testButton} type="submit" className={ready ? "" : "primary"} aria-disabled={!idle} disabled={!model.trim()}>{ready ? texts.start.test_again : texts.start.test}</button>
              {service && (
                <button type="button" aria-disabled={!idle} onClick={() => idle && void attempt("signing_in", signIn(service, profile.trim()))}>
                  {chatgpt && inChatgpt ? texts.start.sign_in_again : fill(texts.start.sign_in_to, { service: serviceName })}
                </button>
              )}
              {service === "aws" && <button type="button" aria-disabled={!idle} onClick={() => idle && void attempt("signing_in", signIn(service, profile.trim(), true))}>{texts.start.use_code}</button>}
              {bedrock && !base.trim() && <button type="button" aria-disabled={!idle} onClick={list}>{texts.start.list_models}</button>}
              {leaving && <button type="button" aria-disabled={!idle} onClick={leave}>{{ aws: texts.start.sign_out_aws, chatgpt: texts.start.sign_out_chatgpt, key: texts.start.forget }[leaving]}</button>}
              {(connecting || listing || signingIn) && (
                <button type="button" onClick={() => {
                  testButton.current?.focus();
                  void attempt("connecting", cancelStep());
                }}>{texts.start.cancel}</button>
              )}
              <span className={`status ${connecting || listing || signingOut ? "" : "running"}`} role="status">
                {connecting ? <><LoaderCircle className="spin" aria-hidden="true" /> {texts.start.asking_model}</> : listing ? <><LoaderCircle className="spin" aria-hidden="true" /> {texts.start.asking_aws}</> : signingIn ? <><LoaderCircle className="spin" aria-hidden="true" /> {texts.start.waiting_sign_in}</> : signingOut ? <><LoaderCircle className="spin" aria-hidden="true" /> {texts.start.signing_out}</> : service && setup.signed_in === service ? texts.start.signed_in : setup.signed_out ? setup.signed_out : ready && texts.start.model_answers}
              </span>
            </div>
            {setup.sign_in && <SignInCode place={setup.sign_in} aws={service === "aws"} />}
            {setup.test && testIsCurrent && (connecting || setup.test.answer !== undefined || setup.failed_step === "connecting") && <Exchange test={setup.test} running={connecting} />}
            {failure("connecting") || failure("listing") || failure("signing_in") || failure("signing_out")}
          </form>
        </Step>
        {stored ? (
          <Step number={2} title={`Continue ${stored.name}`} done>
            <Stored stored={stored} onLeave={launching ? undefined : onLeave} />
          </Step>
        ) : (
        <Step number={2} title={texts.start.targets_step} done={wanted.length > 0}>
          <fieldset disabled={launching}>
            <label>{texts.start.targets}
              <textarea id="targets" rows={3} value={targets} onChange={(event) => setTargets(event.target.value)} placeholder={texts.start.targets_example.join("\n")} spellCheck={false} />
            </label>
            <p className="hint">{texts.start.only_allowed}</p>
            <label className="check">
              <input type="checkbox" checked={hardScope} onChange={(event) => setHardScope(event.target.checked)} />
              <span>{texts.start.hard_scope} <small>{texts.start.hard_scope_hint}</small></span>
            </label>
            {hardScope && (
              <div className="pair">
                <label>{texts.start.allow}
                  <textarea rows={2} value={allow} onChange={(event) => setAllow(event.target.value)} placeholder={texts.start.allow_example} spellCheck={false} />
                </label>
                <label>{texts.start.passage}
                  <textarea rows={2} value={passage} onChange={(event) => setPassage(event.target.value)} placeholder={texts.start.passage_example} spellCheck={false} />
                </label>
              </div>
            )}
          </fieldset>
        </Step>
        )}
        </div>
        {!stored && <>
        <div className="two">
        <Step number={3} title="Test accounts (optional)" done={accounts.length + defaults.given_profiles.length > 0 && !missing.includes("complete the test accounts")}>
          <fieldset disabled={launching}>
            <Accounts problems={accountProblems} accounts={accounts} given={defaults.given_profiles} onChange={setAccounts} />
          </fieldset>
        </Step>
        <Step number={4} title="Brief (optional)" done={!!brief.trim() || !!defaults.long_brief}>
          <fieldset disabled={launching}>
            <div className="actions">
              {texts.brief_sections.map(({ title, hint: help }) => (
                <button key={title} type="button" className="chip" title={help} disabled={brief.includes(`## ${title}\n`) || (!!defaults.long_brief && !brief)} onClick={() => addSection(title)}>+ {title}</button>
              ))}
            </div>
            <textarea ref={briefField} aria-label="Brief" className="brief" rows={4} value={brief} onChange={(event) => setBrief(event.target.value)} placeholder={defaults.long_brief ? `The brief from the command line (${defaults.long_brief} characters) is used. Type here to replace it.` : "What should the agents know about this application?"} />
            <p className="hint">The model provider reads this. Leave out passwords and keys: enter them as test accounts above, or as secrets below.</p>
          </fieldset>
        </Step>
        </div>
        <fieldset className="bare" disabled={launching}>
          <Levels draft={options} given={defaults.options} mode={mode} retest={again} onChange={setOptions} />
          <Options check={check} draft={options} given={defaults.options} onChange={setOptions} />
        </fieldset>
        </>}
      </div>
      <aside className="panel step launch" aria-label="Start">
        <div className="step-body">
          <fieldset disabled={launching}>
            {!stored && <><label>{texts.start.name}
              <input value={name} maxLength={100} onChange={(event) => setName(event.target.value)} placeholder={texts.start.name_example} autoComplete="off" spellCheck={false} />
            </label>
            <div className="modes" role="radiogroup" aria-label={texts.start.depth}>
              {texts.depths.map(({ name, hint: help }) => (
                <label key={name} className="mode">
                  <input type="radio" name="mode" value={name} checked={mode === name} onChange={() => setMode(name)} />
                  <span>{name} <small>{help}</small></span>
                </label>
              ))}
            </div>
            {!retest && <div className="plans" role="radiogroup" aria-label={texts.start.checks}>
              {texts.check_plans.map(({ name, label, hint: help }) => (
                <label key={name} title={help}>
                  <input type="radio" name="checks" value={name} checked={options.checks === name} onChange={() => setOptions({ ...options, checks: name })} />
                  <span>{label}</span>
                </label>
              ))}
              <p className="hint">{texts.check_plans.find(({ name }) => name === options.checks)?.hint}</p>
            </div>}</>}
            <label>{texts.start.budget}
              <input inputMode="decimal" value={budget} onChange={(event) => setBudget(event.target.value)} placeholder={texts.start.no_limit} aria-invalid={check?.budget_ok === false} autoComplete="off" />
            </label>
            {stored && stored.spent > 0 && <p className="hint">This scan has already cost ${stored.spent.toFixed(2)}. That counts towards the budget.</p>}
          </fieldset>
          <button type="button" className="primary start" aria-disabled={!idle} disabled={!check || missing.length > 0} onClick={start}>
            {launching ? <><LoaderCircle className="spin" aria-hidden="true" /> {texts.start.preparing}</> : <><Play aria-hidden="true" /> {stored ? "Continue the scan" : retest ? "Start the re-test" : texts.start.start}</>}
          </button>
          {idle && missing.length > 0 && <p className="hint">{fill(texts.start.still_to_do, { steps: missing.join(", ") })}</p>}
          {last?.problem && <p className="error" role="alert">{last.problem}</p>}
          {failure("launching")}
        </div>
      </aside>
      <footer className="copyright">© 2026 Jakob Kretz (amberowl). Based on Strix, © 2025 OmniSecure Inc. Licensed under Apache 2.0.</footer>
    </main>
  );
}

export function Setup({ setup }: { setup: SetupState }) {
  const [defaults, setDefaults] = useState<Defaults | null>(null);
  const [wanted, setWanted] = useState(planned);
  const [stored, setStored] = useState<StoredScan | null>(null);
  const [retest, setRetest] = useState<RetestScan | null>(null);
  const [problem, setProblem] = useState("");
  const [refused, setRefused] = useState("");
  const { connection } = useStore();
  const missing = !defaults;
  const leave = () => {
    forgetPlan();
    setWanted(null);
    setStored(null);
    setRetest(null);
    setTimeout(() => document.getElementById("targets")?.focus());
  };
  useEffect(() => {
    if (connection !== "open" || !missing) return;
    setProblem("");
    setupDefaults().then(setDefaults, (reason: Error) => setProblem(reason.message));
  }, [connection, missing]);
  const asked = connection === "open" && !stored && !retest ? wanted : null;
  useEffect(() => {
    if (!asked) return;
    const { plan, name } = asked;
    (plan === "retest" ? retestScan(name).then(setRetest) : storedScan(name).then(setStored)).catch((reason: Error) => {
      if (store.connection !== "open") return; // asked again after reconnecting
      setRefused(`${name} cannot be ${plan === "retest" ? "re-tested" : "continued"}: ${reason.message}`);
      leave();
    });
  }, [asked]);
  // Once the scan runs. A reload of this page keeps it.
  useEffect(() => forgetPlan, []);
  if (problem) return <p className="error empty" role="alert">{problem}</p>;
  if (!defaults || (wanted && !stored && !retest)) return null;
  return (
    <>
      {refused && <div className="notices"><p className="error" role="alert">{refused}</p></div>}
      <Form setup={setup} defaults={defaults} stored={stored} retest={retest} onLeave={leave} />
    </>
  );
}
