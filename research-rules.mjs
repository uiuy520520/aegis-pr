// A sample-specific research heuristic, intentionally opt-in.
export function isPaymentConfirmationSample(expression, path) {
  return (
    /(?:^|\.)(?:confirmPaymentSuccess|processPaymentSuccess)$/.test(
      expression,
    ) && /(?:controller|routes?|handlers?)/i.test(path)
  );
}
