import { useRef, useState } from "react";
import { KeyRound, LoaderCircle } from "lucide-react";
import { cancelSignIn, resumeAfterSignIn, signInAgain, type LostSignIn, type SignInPlace } from "./store";
import { texts } from "./texts";

export function SignInCode({ place, aws = false }: { place: SignInPlace; aws?: boolean }) {
  return (
    <div className="sign-in">
      {place.code && <p>{texts.start.check_code} <strong>{place.code}</strong></p>}
      <p className="hint">{place.code ? texts.start.copy_address : texts.start.copy_address_here}</p>
      <code>{place.url}</code>
      {aws && !place.code && <p className="hint">{texts.start.other_computer}</p>}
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
          {lost.signing_in ? <><LoaderCircle className="spin" aria-hidden="true" /> {texts.start.waiting_sign_in}</> : texts.start.sign_in_again}
        </button>
        {aws && <button type="button" aria-disabled={lost.signing_in} onClick={() => lost.signing_in || run(signInAgain(true))}>{texts.start.use_code}</button>}
        {lost.signing_in && <button type="button" onClick={() => { signInButton.current?.focus(); run(cancelSignIn()); }}>{texts.start.cancel}</button>}
        <button type="button" onClick={() => run(resumeAfterSignIn())}>I signed in elsewhere, continue</button>
      </div>
    </section>
  );
}
