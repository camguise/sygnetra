document.addEventListener("change", (event) => {
  if (event.target.id === "issue-template") applyIssueTemplate(event.target);
  if (event.target.id === "issue-algorithm") toggleKeySettings("issue-algorithm", "issue-rsa-settings", "issue-ecdsa-settings");
  if (event.target.id === "template-algorithm") toggleKeySettings("template-algorithm", "template-rsa-settings", "template-ecdsa-settings");
});

document.addEventListener("DOMContentLoaded", () => {
  toggleKeySettings("issue-algorithm", "issue-rsa-settings", "issue-ecdsa-settings");
  toggleKeySettings("template-algorithm", "template-rsa-settings", "template-ecdsa-settings");
});

function toggleKeySettings(algorithmID, rsaID, ecdsaID) {
  const algorithm = document.getElementById(algorithmID);
  const rsaSettings = document.getElementById(rsaID);
  const ecdsaSettings = document.getElementById(ecdsaID);
  if (!algorithm || !rsaSettings || !ecdsaSettings) return;
  const isRSA = algorithm.value === "rsa";
  rsaSettings.hidden = !isRSA;
  ecdsaSettings.hidden = isRSA;
}

function applyIssueTemplate(select) {
  const option = select.selectedOptions[0];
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
  toggleKeySettings("issue-algorithm", "issue-rsa-settings", "issue-ecdsa-settings");
}
