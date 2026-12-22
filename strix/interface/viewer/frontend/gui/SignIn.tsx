import { useRef, useState } from "react";
import { KeyRound, LoaderCircle } from "lucide-react";
import { cancelSignIn, resumeAfterSignIn, signInAgain, type LostSignIn, type SignInPlace } from "./store";

export function SignInCode({ place, aws = false }: { place: SignInPlace; aws?: boolean }) {
  return (
    <div className="sign-in">
      {place.code && <p>Check that the browser shows this code: <strong>{place.code}</strong></p>}
      <p className="hint">If no browser window opened, copy this address into one{place.code ? "" : " on this computer"}:</p>
      <code>{place.url}</code>
      {aws && !place.code && <p className="hint">Is your browser on another computer? Cancel, then choose "Use a code instead".</p>}
    </div>
  );
}

/** The scan has paused until the operator signs in to the model provider again. */
export function SignInAgain({ lost }: { lost: LostSignIn }) {
  const [problem, setProblem] = useState("");
  const signInButton = useRef<HTMLButtonElement>(null);
  const aws = lost.service === "aws";
  const run = (action: Promise<unknown>) => {
    setProblem("");
    action.catch((reason: Error) => setProblem(reason.message));
  };
  return (
    <section className="approval" aria-label="Sign-in needed">
      <header>
        <KeyRound aria-hidden="true" />
        <p role="alert">Your {aws ? "AWS" : "ChatGPT"} sign-in is missing or has expired. The scan is paused.</p>
      </header>
      <p className="hint">
        After you sign in, every paused agent continues with the step it was on.
        {aws && <> AWS profile: <bdi>{lost.aws_profile}</bdi></>}
      </p>
      {lost.sign_in && <SignInCode place={lost.sign_in} aws={aws} />}
      {(problem || lost.error) && <p className="error" role="alert">{problem || lost.error}</p>}
      <div className="actions">
        {/* Stays in place while signing in, so the keyboard focus does. */}
        <button ref={signInButton} type="button" className="primary" aria-disabled={lost.signing_in} onClick={() => lost.signing_in || run(signInAgain())}>
          {lost.signing_in ? <><LoaderCircle className="spin" aria-hidden="true" /> Waiting for the sign-in…</> : "Sign in again"}
        </button>
        {aws && <button type="button" aria-disabled={lost.signing_in} onClick={() => lost.signing_in || run(signInAgain(true))}>Use a code instead</button>}
        {lost.signing_in && <button type="button" onClick={() => { signInButton.current?.focus(); run(cancelSignIn()); }}>Cancel</button>}
        <button type="button" onClick={() => run(resumeAfterSignIn())}>I signed in elsewhere, continue</button>
      </div>
    </section>
  );
}
