import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { useAnnounce } from "@/app/announcer";
import { useClient } from "@/api/queries";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

import { SettingsSection } from "./SettingsSection";

export const TOKEN_INPUT_ID = "settings-token";

/**
 * Enter or forget the API token. It is kept for this tab only (sessionStorage) and never
 * shown back: the field always starts empty and only says whether a token is set.
 */
export function TokenForm() {
  const client = useClient();
  const queries = useQueryClient();
  const announce = useAnnounce();
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [hasToken, setHasToken] = useState(() => client.tokenStore.get() !== null);

  const refresh = () => {
    setHasToken(client.tokenStore.get() !== null);
    void queries.invalidateQueries();
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    try {
      client.tokenStore.set(value);
    } catch (problem) {
      setError(problem instanceof RangeError ? problem.message : "This browser would not keep the token.");
      return;
    }
    setValue("");
    setError(null);
    refresh();
    announce("Token saved for this tab.");
  };

  const forget = () => {
    client.tokenStore.clear();
    setValue("");
    setError(null);
    refresh();
    announce("Token forgotten.");
  };

  return (
    <SettingsSection
      id="token-heading"
      title="API token"
      note={
        <>
          {hasToken ? "A token is set for this tab." : "No token is set."} It is kept until you close this tab and is never
          shown again.
        </>
      }
    >
      <form onSubmit={submit} className="grid gap-4" aria-labelledby="token-heading">
        <Field id={TOKEN_INPUT_ID} label={hasToken ? "Replace token" : "Token"} error={error} hint="The value of GVA_API_TOKEN on the server.">
          {(control) => (
            <Input
              {...control}
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={value}
              onChange={(event) => setValue(event.target.value)}
            />
          )}
        </Field>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" disabled={!value.trim()}>
            Save token
          </Button>
          {hasToken ? <Button onClick={forget}>Forget token</Button> : null}
        </div>
      </form>
    </SettingsSection>
  );
}
