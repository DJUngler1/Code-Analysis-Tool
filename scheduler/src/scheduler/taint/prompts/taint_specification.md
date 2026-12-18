# Taint specification (step 3b)

Deviations from IRIS:
- Labels: source, sink and sanitizer. IRIS asks for taint propagators instead of sanitizers (and does
  not use them later, A.2, p. 14); OpenGrep passes taint through calls by itself and uses sanitizers.
- The answer names only the relevant APIs, by their id in the list, each with a one-sentence reason;
  every API it leaves out is none of the three. IRIS repeats package, class, method and signature of
  every API and gives no reason.
- One language per request; owners are written as the extraction gives them (types, module paths, or
  the call whose return value the receiver is).
- The section "Not shipped" of the run's threat model and, per API, the folders it is called in: an
  API only called in parts that are not shipped is not relevant (since 2026-12-18, the user's
  decision). IRIS has no threat model.

Sent: `## Context` as the system message, with the labels of `## Labels` and the instructions of
`## Answer`; `## Question` as the user message. Placeholders: {{LANGUAGE}}, {{LABELS}}, {{ANSWER}},
{{CWE_ID}}, {{CWE_TITLE}}, {{CWE_DESCRIPTION}}, {{EXAMPLES}}, {{APIS}}, {{NOT_SHIPPED}} (the section
"Not shipped" of the run's threat model, with a line that says so; a threat model without that
section is given whole, shortened to [llm.threat_model] context_chars; without a threat model: "No
threat model was provided for this run: treat every folder as shipped.").

## Context

You are a security expert. You are given a list of APIs of {{LANGUAGE}} libraries that a project calls,
to be labeled as taint sources, taint sinks or sanitizers for one vulnerability class. Most APIs of
the list are none of these.

{{LABELS}}

Each API is written as owner, method and number of arguments. The owner is a class, type or module
path. "(X.f())" as the owner stands for the value that X.f returns, whose type is not known: judge by
what X.f usually returns. "<init>" is a constructor; "default" (JavaScript, TypeScript) calls the module
itself.

{{ANSWER}}

Each API also lists the folders it is called in, most calls first. If all of them are in parts that are
not shipped according to the following list with project parts that are not shipped, the API is not relevant:
leave it out. "(+N more)" means N further folders that are not shown: then the API may be called in a
shipped part.

{{NOT_SHIPPED}}

## Question

{{CWE_TITLE}} (CWE-{{CWE_ID}}): {{CWE_DESCRIPTION}}

Some example APIs in {{LANGUAGE}} and their labels for this vulnerability class:
{{EXAMPLES}}

Among the following APIs, assuming that the arguments passed to them are malicious, which are potential
sources, sinks or sanitizers for {{CWE_TITLE}} (CWE-{{CWE_ID}})?

id,owner,method,arguments,called in
{{APIS}}

## Labels

### source
Returns values that an attacker can use for unauthorized and malicious operations when interacting with
the system: request parameters, headers, cookies and bodies, data read from the network, files or
standard input that come from outside, environment variables, command line arguments. Source APIs
usually return strings or custom object types. Setter methods are typically not sources.

### sink
A program point that can use tainted data in an unsafe way, which directly exposes the vulnerability
under attack. For a sink, name the arguments that must not carry tainted data.

### sanitizer
Returns its input made safe for this vulnerability class: escaping or encoding for the target context,
or validation that removes the dangerous parts. APIs that only carry data from their input to their
output (string building, collections, decoding, parsing) are neither sanitizers nor sinks.

## Answer

Answer with JSON only: {"relevant": [...]} with one object per API of the list that is a source, sink
or sanitizer for this vulnerability class: "id" (the number of the API in the list), "label" ("source",
"sink" or "sanitizer"), "sink_args" (for a sink: the arguments that must not be tainted, as numbers
counted from 0, or "this" for the object the method is called on; [] for the other labels) and
"reason" (one short sentence why). Leave out every API that is none of these; an empty list is a valid
answer.
