<script>
$(function() {
	$('#sdppSettingsForm').pkpHandler('$.pkp.controllers.form.AjaxFormHandler');
});
</script>

<form class="pkp_form" id="sdppSettingsForm" method="post" action="{url router=$smarty.const.ROUTE_COMPONENT op="manage" category="generic" plugin=$pluginName verb="settings" save=true}">
	{csrf}
	{include file="controllers/notification/inPlaceNotification.tpl" notificationId="sdppSettingsFormNotification"}

	<div id="sdpp-ojs-wizard" data-browser-mod="{$browserMod|escape}" data-existing-selectors="{$existingSelectorsJson|escape}">
		<p><strong>SDPP Provenance for OJS</strong> — Publish your journal's post-quantum ML-DSA public key and automatically sign published PDF galleys. Private keys are generated locally in your browser and never stored in the OJS database.</p>

		{fbvFormArea id="sdppIdentityArea" title="Journal Domain & Key"}
			{fbvFormSection label="Journal Domain" for="sdpp_domain"}
				{fbvElement type="text" id="sdpp_domain" name="domain" value=$domain required=true}
			{/fbvFormSection}
			{fbvFormSection label="Selector" for="sdpp_selector"}
				{fbvElement type="text" id="sdpp_selector" name="activeSelector" value=$activeSelector required=true}
			{/fbvFormSection}
			{fbvFormSection label="Browser Key Generator (private key never leaves your computer)"}
				<label for="sdpp_pass">Passphrase to encrypt downloaded .pem (required, at least 8 characters):</label>
				<input type="password" id="sdpp_pass" minlength="8" autocomplete="new-password" placeholder="At least 8 characters" style="width:100%;max-width:340px;" />
				<p style="margin-top:8px;">
					<button type="button" class="pkp_button" id="sdpp-ojs-gen-btn">Generate ML-DSA-87 Key Pair</button>
				</p>
				<p>Use DNSSEC if available. Use a fresh selector and publish the DNS record. For unsigned DNS, <a href="https://sdpp.net/publishers.html#witnesses">request a capture</a> and select both checks below to confirm publication before signing.</p>
				<p><label><input type="checkbox" id="sdpp-check-witnesses" checked /> Check the public record after three resolvers agree on unsigned DNS. Internet Archive and Arquivo.pt see your IP address and key URL.</label></p>
				<p><label><input type="checkbox" id="sdpp-check-site" /> Fetch the website files (.txt and optional .pub).</label></p>
				<button type="button" class="pkp_button" id="sdpp-ojs-check-btn">Check domain setup</button>
				<div id="sdpp-ojs-msg" style="margin-top:6px;"></div>
				<div id="sdpp-ojs-dns" style="display:none;margin-top:8px;padding:8px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:4px;">
					<div><strong>Add this DNS TXT record:</strong></div>
					<div>Host: <code id="sdpp-ojs-dns-host"></code></div>
					<div>Value: <code id="sdpp-ojs-dns-val"></code></div>
				</div>
			{/fbvFormSection}
			{fbvFormSection label="Labeled website record (.txt), not the DNS TXT value" for="sdpp_txt"}
				{fbvElement type="textarea" id="sdpp_txt" name="keyTxt" value=$keyTxt rows=2}
			{/fbvFormSection}
			{fbvFormSection label="Optional labeled public key (.pub)" for="sdpp_pub"}
				{fbvElement type="textarea" id="sdpp_pub" name="keyPub" value=$keyPub rows=4}
			{/fbvFormSection}
		{/fbvFormArea}

		{fbvFormArea id="sdppSigningArea" title="Automatic Galley PDF Signing"}
			<p>Status: <strong>{$cliStatus.message|escape}</strong></p>
			<p>The key file at <code>[sdpp] key_path</code> starts with the domain and selector it signs as (<code>SDPP-Domain: {$domain|escape}</code> and <code>SDPP-Selector: {$activeSelector|escape}</code>). Galleys are signed only when both are this journal's saved domain and selector and its key record is active; otherwise PDFs stay unchanged.</p>
			{fbvFormSection list=true}
				{fbvElement type="checkbox" id="sdpp_autoSign" name="autoSign" value=1 checked=$autoSign label="Automatically embed SDPP signature into PDF galleys on Publication::publish"}
				{fbvElement type="checkbox" id="sdpp_timestamp" name="timestamp" value=1 checked=$timestamp label="Include DNSSEC evidence and a trusted timestamp. Cloudflare receives the selector name; Certum (or DigiCert / Sectigo for a signature alone) receives a hash and nonce."}
				{fbvElement type="checkbox" id="sdpp_showBadge" name="showBadge" value=1 checked=$showBadge label="Show SDPP verification badge on published article pages"}
			{/fbvFormSection}
			{fbvFormSection label="Optional sdpp CLI path (or configure [sdpp] in config.inc.php)" for="sdpp_cliPath"}
				{fbvElement type="text" id="sdpp_cliPath" name="cliPath" value=$cliPath placeholder="/usr/local/bin/sdpp"}
			{/fbvFormSection}
		{/fbvFormArea}
	</div>

	{fbvFormButtons}
</form>

<script src="{$adminScript|escape}"></script>
