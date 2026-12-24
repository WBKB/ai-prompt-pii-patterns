import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  patterns,
  patternCatalog,
  getPattern,
  luhnCheck,
  ibanCheck,
  detectEntities,
  redactPrompt,
  restoreResponse,
} from "../src/index.mjs";

const fixtures = JSON.parse(
  readFileSync(new URL("../fixtures/synthetic-prompts.json", import.meta.url), "utf8"),
);

const ids = (text, options) => detectEntities(text, options).map((e) => e.id);
const values = (text, options) => detectEntities(text, options).map((e) => e.value);

describe("catalog", () => {
  test("contains 12-15 well-formed patterns with unique ids", () => {
    assert.ok(patternCatalog.length >= 12 && patternCatalog.length <= 15, "got " + patternCatalog.length);
    const seen = new Set();
    for (const p of patternCatalog) {
      for (const key of ["id", "category", "label", "pattern", "flags", "placeholderPrefix", "notes"]) {
        assert.equal(typeof p[key], "string", p.id + " missing " + key);
        assert.ok(p[key].length > 0, p.id + " empty " + key);
      }
      assert.ok(["pii", "secret", "network"].includes(p.category), p.id + " bad category");
      assert.ok(p.flags.includes("g"), p.id + " flags must include g");
      assert.match(p.placeholderPrefix, /^[A-Z][A-Z_]*$/);
      assert.doesNotThrow(() => new RegExp(p.pattern, p.flags), p.id + " regex does not compile");
      assert.ok(!seen.has(p.id), "duplicate id " + p.id);
      seen.add(p.id);
    }
  });

  test("covers all three categories", () => {
    const cats = new Set(patternCatalog.map((p) => p.category));
    assert.deepEqual([...cats].sort(), ["network", "pii", "secret"]);
  });

  test("getPattern returns compiled regex", () => {
    assert.ok(getPattern("email").regex instanceof RegExp);
    assert.equal(getPattern("does_not_exist"), undefined);
    assert.equal(patterns.length, patternCatalog.length);
  });
});

describe("Luhn check", () => {
  test("accepts published test card numbers", () => {
    for (const n of ["4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111", "5555555555554444", "378282246310005", "6011111111111117"]) {
      assert.equal(luhnCheck(n), true, n);
    }
  });
  test("rejects bad checksums, wrong lengths and repeated digits", () => {
    for (const n of ["4111111111111112", "1234567812345678", "411111111111", "41111111111111111111", "0000000000000000", "abcd", ""]) {
      assert.equal(luhnCheck(n), false, n);
    }
  });
});

describe("IBAN check", () => {
  test("accepts valid IBANs, compact or grouped", () => {
    for (const n of ["GB82WEST12345698765432", "GB82 WEST 1234 5698 7654 32", "DE89370400440532013000", "FR1420041010050500013M02606", "NL91ABNA0417164300"]) {
      assert.equal(ibanCheck(n), true, n);
    }
  });
  test("rejects bad checksums, wrong lengths and unknown countries", () => {
    for (const n of ["GB82WEST12345698765433", "DE8937040044053201300", "ZZ82000000000000000000", "GB82", ""]) {
      assert.equal(ibanCheck(n), false, n);
    }
  });
});

const JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJleGFtcGxlIn0.EXAMPLEONLYSIGNATURE000";
const PEM_RSA = "-----BEGIN RSA PRIVATE KEY-----\nFAKEFAKE\n-----END RSA PRIVATE KEY-----";
const PEM_SSH = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----";

describe("individual patterns: positives", () => {
  const positives = [
    ["email", "write to alice.example@example.com please", "alice.example@example.com"],
    ["email", "tags: bob+news@example.org.", "bob+news@example.org"],
    ["us_phone", "call (415) 555-0134 now", "(415) 555-0134"],
    ["us_phone", "call 415-555-0199 now", "415-555-0199"],
    ["us_phone", "call +1 415 555 0142 now", "+1 415 555 0142"],
    ["us_phone", "call 415.555.0111 now", "415.555.0111"],
    ["us_ssn", "ssn 123-45-6789.", "123-45-6789"],
    ["us_ssn", "ssn 234 56 7890.", "234 56 7890"],
    ["credit_card", "card 4111 1111 1111 1111 ok", "4111 1111 1111 1111"],
    ["credit_card", "amex 378282246310005 ok", "378282246310005"],
    ["ipv4", "from 203.0.113.42 timed out", "203.0.113.42"],
    ["mac_address", "nic 02:42:ac:11:00:02 up", "02:42:ac:11:00:02"],
    ["mac_address", "nic 02-42-AC-11-00-03 up", "02-42-AC-11-00-03"],
    ["jwt", "t=" + JWT, JWT],
    ["aws_access_key_id", "id AKIAEXAMPLE0000FAKE1 end", "AKIAEXAMPLE0000FAKE1"],
    ["aws_access_key_id", "id ASIAEXAMPLE0000FAKE1 end", "ASIAEXAMPLE0000FAKE1"],
    ["github_token", "ghp_EXAMPLEONLY0000000000000000000000FAKE", "ghp_EXAMPLEONLY0000000000000000000000FAKE"],
    ["github_token", "github_pat_EXAMPLEONLY0000000000_FAKEFAKEFAKE", "github_pat_EXAMPLEONLY0000000000_FAKEFAKEFAKE"],
    ["slack_token", "xoxb-000000000000-EXAMPLEONLYFAKE", "xoxb-000000000000-EXAMPLEONLYFAKE"],
    ["bearer_token", "Authorization: Bearer sk_test_FAKE0000EXAMPLE1111", "sk_test_FAKE0000EXAMPLE1111"],
    ["generic_secret_assignment", "API_KEY=EXAMPLEONLY0000FAKE", "EXAMPLEONLY0000FAKE"],
    ["generic_secret_assignment", 'password: "hunter2fake99"', "hunter2fake99"],
    ["url_credentials", "postgres://appuser:FAKEPASSW0RD@db.example.com/app", "FAKEPASSW0RD"],
    ["iban", "iban GB82 WEST 1234 5698 7654 32 end", "GB82 WEST 1234 5698 7654 32"],
    ["pem_private_key", PEM_RSA, PEM_RSA],
    ["pem_private_key", PEM_SSH, PEM_SSH],
  ];
  for (const [id, text, expected] of positives) {
    test(id + " matches " + JSON.stringify(expected.slice(0, 40)), () => {
      const found = detectEntities(text);
      assert.equal(found.length, 1, "expected exactly one entity, got " + JSON.stringify(found.map((e) => [e.id, e.value])));
      assert.equal(found[0].id, id);
      assert.equal(found[0].value, expected);
    });
  }

  test("every catalog pattern has at least one positive test", () => {
    const covered = new Set(positives.map(([id]) => id));
    for (const p of patternCatalog) assert.ok(covered.has(p.id), "no positive test for " + p.id);
  });
});

describe("false-positive guards", () => {
  const negatives = [
    ["card failing Luhn", "order 4111 1111 1111 1112 shipped"],
    ["random 16-digit id", "invoice 1234567812345678"],
    ["structurally invalid SSN area 000", "000-12-3456"],
    ["structurally invalid SSN area 666", "666-12-3456"],
    ["structurally invalid SSN area 9xx", "900-12-3456"],
    ["SSN with 00 group", "123-00-4567"],
    ["SSN with 0000 serial", "123-45-0000"],
    ["SSN with mixed separators", "123-45 6789"],
    ["undashed 9 digits", "123456789"],
    ["bare 10-digit id", "account 4155550134"],
    ["phone area code starting with 1", "call 115-555-0134"],
    ["short phone", "ext 555-0134"],
    ["invalid IPv4 octet", "host 999.1.1.1"],
    ["five-part version string", "version 1.2.3.4.5 released"],
    ["IBAN failing checksum", "GB82WEST12345698765433"],
    ["env var reference", "API_KEY=\${API_KEY}"],
    ["angle-bracket placeholder", "apiKey: <your-api-key>"],
    ["literal placeholder word", "SESSION_SECRET=placeholder"],
    ["short assignment value", "password: abc"],
    ["truncated PEM block", "-----BEGIN RSA PRIVATE KEY-----\nFAKEFAKE"],
    ["plain prose", "Please summarise the quarterly report in three bullet points."],
  ];
  for (const [name, text] of negatives) {
    test("does not flag: " + name, () => {
      assert.deepEqual(detectEntities(text), [], JSON.stringify(values(text)));
    });
  }

  test("URL username without a password is not treated as a credential", () => {
    assert.ok(!ids("ssh://deploy@192.0.2.10/srv").includes("url_credentials"));
  });

  test("password inside URL credentials is not reported as an email", () => {
    assert.deepEqual(ids("postgres://appuser:FAKEPASSW0RD@db.example.com/app"), ["url_credentials"]);
  });

  test("known limitation: bare four-part version strings look like IPv4", () => {
    // Documented in the ipv4 notes; kept here so a future change is deliberate.
    assert.deepEqual(ids("upgrade to 2.3.4.5"), ["ipv4"]);
  });
});

describe("redactPrompt", () => {
  test("uses deterministic placeholders and reuses them for repeated values", () => {
    const { redacted, map } = redactPrompt(
      "mail alice.example@example.com, then bob.example@example.com, then alice.example@example.com again",
    );
    assert.equal(redacted, "mail [EMAIL_1], then [EMAIL_2], then [EMAIL_1] again");
    assert.deepEqual(map, { "[EMAIL_1]": "alice.example@example.com", "[EMAIL_2]": "bob.example@example.com" });
  });

  test("is deterministic across independent calls", () => {
    const text = "a 203.0.113.1 b alice.example@example.com c 203.0.113.2";
    assert.deepEqual(redactPrompt(text), redactPrompt(text));
  });

  test("numbers each placeholder prefix independently", () => {
    const { redacted } = redactPrompt("alice.example@example.com 203.0.113.42 bob.example@example.com 198.51.100.7");
    assert.equal(redacted, "[EMAIL_1] [IP_1] [EMAIL_2] [IP_2]");
  });

  test("returns entities with offsets and per-pattern counts", () => {
    const text = "from 203.0.113.42 by alice.example@example.com";
    const { entities, counts } = redactPrompt(text);
    assert.deepEqual(counts, { ipv4: 1, email: 1 });
    for (const e of entities) assert.equal(text.slice(e.start, e.end), e.value);
    assert.equal(entities[1].placeholder, "[EMAIL_1]");
  });

  test("does not reuse placeholder tokens already present in the input", () => {
    const { redacted, map } = redactPrompt("literal [EMAIL_1] and real erin.example@example.com");
    assert.equal(redacted, "literal [EMAIL_1] and real [EMAIL_2]");
    assert.deepEqual(map, { "[EMAIL_2]": "erin.example@example.com" });
  });

  test("existingMap continues numbering across prompts in one conversation", () => {
    const first = redactPrompt("alice.example@example.com");
    const second = redactPrompt("bob.example@example.com and alice.example@example.com", { existingMap: first.map });
    assert.equal(second.redacted, "[EMAIL_2] and [EMAIL_1]");
    assert.equal(second.map["[EMAIL_1]"], "alice.example@example.com");
  });

  test("options.only / exclude / categories filter patterns", () => {
    const text = "alice.example@example.com at 203.0.113.42 with AKIAEXAMPLE0000FAKE1";
    assert.equal(redactPrompt(text, { only: ["email"] }).redacted, "[EMAIL_1] at 203.0.113.42 with AKIAEXAMPLE0000FAKE1");
    assert.equal(redactPrompt(text, { exclude: ["email"] }).redacted, "alice.example@example.com at [IP_1] with [AWS_KEY_1]");
    assert.equal(redactPrompt(text, { categories: ["network"] }).redacted, "alice.example@example.com at [IP_1] with AKIAEXAMPLE0000FAKE1");
  });

  test("leaves clean text unchanged with an empty map", () => {
    const text = "Explain quicksort in one paragraph.";
    const r = redactPrompt(text);
    assert.equal(r.redacted, text);
    assert.deepEqual(r.map, {});
    assert.deepEqual(r.entities, []);
  });

  test("rejects non-string input", () => {
    assert.throws(() => redactPrompt(null), TypeError);
    assert.throws(() => detectEntities(42), TypeError);
    assert.throws(() => restoreResponse(undefined, {}), TypeError);
  });
});

describe("restoreResponse", () => {
  test("restores placeholders, including two-digit indices", () => {
    const emails = Array.from({ length: 12 }, (_, i) => "user" + i + ".example@example.com");
    const { redacted, map } = redactPrompt(emails.join(", "));
    assert.ok(redacted.includes("[EMAIL_12]"));
    assert.equal(restoreResponse(redacted, map), emails.join(", "));
  });

  test("leaves unknown placeholders untouched", () => {
    assert.equal(restoreResponse("hi [EMAIL_9] and [FOO_1]", { "[EMAIL_1]": "x@example.com" }), "hi [EMAIL_9] and [FOO_1]");
    assert.equal(restoreResponse("no map", null), "no map");
  });

  test("does not re-replace placeholder-looking text inside restored values", () => {
    const map = { "[EMAIL_1]": "literal [EMAIL_2] text", "[EMAIL_2]": "bob@example.com" };
    assert.equal(restoreResponse("[EMAIL_1]", map), "literal [EMAIL_2] text");
  });

  test("round-trips multi-line secrets", () => {
    const text = "key:\n-----BEGIN EC PRIVATE KEY-----\nFAKE\nFAKE\n-----END EC PRIVATE KEY-----\nend";
    const { redacted, map } = redactPrompt(text);
    assert.equal(redacted, "key:\n[PRIVATE_KEY_1]\nend");
    assert.equal(restoreResponse(redacted, map), text);
  });
});

describe("synthetic fixtures", () => {
  test("dataset has 10-12 cases with unique ids", () => {
    assert.ok(fixtures.cases.length >= 10 && fixtures.cases.length <= 12);
    assert.equal(new Set(fixtures.cases.map((c) => c.id)).size, fixtures.cases.length);
  });

  for (const c of fixtures.cases) {
    test(c.id + ": expected counts, categories and round-trip", () => {
      const r = redactPrompt(c.prompt);
      assert.deepEqual(r.counts, c.expected.counts);
      const cats = {};
      for (const e of r.entities) cats[e.category] = (cats[e.category] ?? 0) + 1;
      assert.deepEqual(cats, c.expected.categories);
      assert.equal(restoreResponse(r.redacted, r.map), c.prompt);
      for (const e of r.entities) {
        assert.ok(!r.redacted.includes(e.value), "value left in redacted output for " + e.id);
      }
    });
  }

  test("fixtures contain only synthetic contact data", () => {
    const all = fixtures.cases.map((c) => c.prompt).join("\n");
    for (const e of detectEntities(all, { only: ["email"] })) {
      assert.match(e.value, /[@.]example\.(?:com|org|net|internal)$/, "non-example email domain: " + e.value);
    }
    for (const e of detectEntities(all, { only: ["ipv4"] })) {
      assert.match(e.value, /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./, "non-documentation IP: " + e.value);
    }
    for (const e of detectEntities(all, { only: ["us_phone"] })) {
      assert.match(e.value, /555[ .-]01\d\d$/, "phone outside fictional 555-01xx range: " + e.value);
    }
  });
});
