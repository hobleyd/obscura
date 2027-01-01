// These run inside web pages, in the extension's isolated world: they are
// sent as source, so each must stand alone. The page can see what is typed
// into it, and nothing else.
//
// `autocomplete` is read as written: Firefox's property is empty for the values
// it doesn't know, one-time-code among them.

/// What this frame asks for. `typed` also returns what's in the login form.
export function survey(typed = false) {
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && !el.disabled && !el.readOnly && box.width > 8 && box.height > 8 && style.visibility !== "hidden" && Number(style.opacity) > 0.1;
  };
  const inputs = [...document.querySelectorAll("input")].filter(shown);
  const hint = (el) => `${el.getAttribute("autocomplete") ?? ""} ${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") ?? ""}`;
  const passwords = inputs.filter((el) => el.type === "password");
  const code = inputs.some(
    (el) => el.type !== "password" && /one-time-code|\b(otp|totp|2fa|mfa)|one.?time|(auth\w*|verif\w*|security).?code/i.test(hint(el)),
  );
  const names = inputs.filter((el) => ["text", "email", "tel", ""].includes(el.type) && /user|e-?mail|login|account/i.test(`${el.type} ${hint(el)}`));
  const result = { origin: location.origin, login: passwords.length > 0 || (!code && names.length > 0), code };
  if (typed) {
    const password = passwords.find((el) => el.value);
    const before = inputs.filter((el) => ["text", "email", "tel"].includes(el.type) && (!password || el.compareDocumentPosition(password) & 4));
    result.typed = { username: (names.find((el) => el.value) ?? before.at(-1))?.value ?? "", password: password?.value ?? "" };
  }
  return result;
}

export function fillLogin(origin, username, password) {
  if (location.origin !== origin) return false;
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && !el.disabled && !el.readOnly && box.width > 8 && box.height > 8 && style.visibility !== "hidden" && Number(style.opacity) > 0.1;
  };
  const type = (el, value) => {
    el.focus();
    el.value = value;
    el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText", data: value }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter(shown);
  const secret = inputs.find((el) => el.type === "password" && !/new-password/i.test(el.getAttribute("autocomplete") ?? ""));
  const named = inputs.filter((el) => ["text", "email", "tel", ""].includes(el.type) && !/one-time-code/i.test(el.getAttribute("autocomplete") ?? ""));
  const likely = named.filter((el) => /user|e-?mail|login|account/i.test(`${el.type} ${el.getAttribute("autocomplete") ?? ""} ${el.name} ${el.id} ${el.placeholder}`));
  // The likely one in the password's own form, else the last before it.
  const near = (list) => (secret ? list.filter((el) => el.form === secret.form && el.compareDocumentPosition(secret) & 4) : list);
  const name = near(likely)[0] ?? (secret ? near(named).at(-1) : undefined) ?? likely[0];
  let done = false;
  if (name && username) {
    type(name, username);
    done = true;
  }
  if (secret && password) {
    type(secret, password);
    done = true;
  }
  return done;
}

export function fillCode(origin, code) {
  if (location.origin !== origin) return false;
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && !el.disabled && !el.readOnly && box.width > 8 && box.height > 8 && style.visibility !== "hidden" && Number(style.opacity) > 0.1;
  };
  const type = (el, value) => {
    el.focus();
    el.value = value;
    el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertText", data: value }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter((el) => el.type !== "password" && shown(el));
  // One box for each digit.
  const boxes = inputs.filter((el) => el.maxLength === 1);
  if (boxes.length === code.length) {
    boxes.forEach((el, i) => type(el, code[i]));
    return true;
  }
  const hint = (el) => `${el.getAttribute("autocomplete") ?? ""} ${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") ?? ""}`;
  const box = inputs.find((el) => /one-time-code|\b(otp|totp|2fa|mfa)|one.?time|(auth\w*|verif\w*|security).?code/i.test(hint(el)));
  if (box) type(box, code);
  return Boolean(box);
}
