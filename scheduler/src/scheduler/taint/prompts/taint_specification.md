# Taint specification (step 3b)

DRAFT (2026-12-18), to be reviewed. After the prompt of IRIS for labelling external APIs (Li et al.,
ICLR 2025, Listing 1, p. 15): system message with the task and the labels, user message with the
CWE's description, few-shot examples (one per label and a negative one, A.3, p. 15) and a batch of
APIs as CSV (30 per request, C.3, p. 20).

Deviations from IRIS:
- Labels: source, sink and sanitizer. IRIS asks for taint propagators instead of sanitizers (and does
  not use them later, A.2, p. 14); OpenGrep passes taint through calls by itself and uses sanitizers.
- The answer names only the relevant APIs, by their id in the list, each with a one-sentence reason;
  every API it leaves out is none of the three. IRIS repeats package, class, method and signature of
  every API and gives no reason.
- One language per request; owners are written as the extraction gives them (types, module paths, or
  the call whose return value the receiver is).

Sent: `## Context` as the system message, with the labels of `## Labels` and the instructions of
`## Answer`; `## Question` as the user message. Placeholders: {{LANGUAGE}}, {{LABELS}}, {{ANSWER}},
{{CWE_ID}}, {{CWE_TITLE}}, {{CWE_DESCRIPTION}}, {{EXAMPLES}}, {{APIS}}.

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

## Question

{{CWE_TITLE}} (CWE-{{CWE_ID}}): {{CWE_DESCRIPTION}}

Some example APIs in {{LANGUAGE}} and their labels for this vulnerability class:
{{EXAMPLES}}

Among the following APIs, assuming that the arguments passed to them are malicious, which are potential
sources, sinks or sanitizers for {{CWE_TITLE}} (CWE-{{CWE_ID}})?

id,owner,method,arguments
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
