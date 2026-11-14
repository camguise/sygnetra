document.addEventListener("change", (event) => {
  if (event.target.id !== "issue-template") return;
  const option = event.target.selectedOptions[0];
  if (!option) return;
  const fields = {
    "issue-organization": "organization",
    "issue-organizational-unit": "organizationalUnit",
    "issue-country": "country",
    "issue-province": "province",
    "issue-locality": "locality",
    "issue-algorithm": "algorithm",
    "issue-key-bits": "keyBits",
    "issue-curve": "curve",
    "issue-validity": "validityDays",
  };
  for (const [id, attribute] of Object.entries(fields)) {
    const field = document.getElementById(id);
    if (field) field.value = option.dataset[attribute] ?? "";
  }
});
