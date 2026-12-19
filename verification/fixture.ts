export function reviewFixture(res, err) {
  return res.status(500).json({ message: err.message });
}
