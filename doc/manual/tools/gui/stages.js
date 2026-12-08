'use strict';
// The stages of the front page, in order (they share one GUI session). Each is [name, async (ctx) => ...];
// ctx.shot(file, { title, press }) saves a picture and, when one button is pushed at that step, where it is.
module.exports = [
  ['create', async ({ click, type, enter, until, ev, sleep, shot, button, dump, LUGGAGE_PASSPHRASE }) => {
    await click('Create luggage');
    await type(`document.querySelectorAll('input.mono')[0]`, '~/Documents');
    await type(`document.querySelectorAll('input.mono')[1]`, 'luggage.lug');
    await sleep(800);
    await click('Passphrase');
    await type(`document.querySelectorAll('.firstdetail input')[0]`, LUGGAGE_PASSPHRASE);
    await type(`document.querySelectorAll('.firstdetail input')[1]`, LUGGAGE_PASSPHRASE);
    await sleep(600);
    await shot('gui-create-form.png', { title: 'Create luggage: choose where and how it unlocks', press: button('Create luggage') });
    await click('Create luggage');
    await until(button('Open luggage.lug'), 'the open button', 120000);
    await sleep(500);
    await shot('gui-create-done.png', { title: 'Created; open it once to prove the passphrase works', press: button('Open luggage.lug') });
    await click('Open luggage.lug');
    await until(`document.querySelector('input[type=password]')`, 'the unlock view');
    await type(`document.querySelector('input[type=password]')`, LUGGAGE_PASSPHRASE);
    await shot('gui-create-unlock.png', { title: 'Unlock it with the passphrase or your hardware key', press: button('Unlock') });
    await enter(`document.querySelector('input[type=password]')`);
    await until(`document.querySelector('.tabs')`, 'the opened luggage', 120000);
    await sleep(600);
  }],

  ['secrets', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Secrets')}.click(), 1`);
    await click('New secret');
    await until(`document.querySelector('.askpanel input')`, 'the name prompt');
    await type(`document.querySelector('.askpanel input')`, 'example.org');
    await enter(`document.querySelector('.askpanel input')`);
    await until(`document.querySelector('.detail textarea') && !document.querySelector('.detail textarea').readOnly`, 'the secret editor');
    await type(`document.querySelector('.detail textarea')`, 'user: me@example.org\npass: correct-horse-1');
    await ev(`typeof fitTextarea === 'function' && fitTextarea(document.querySelector('.detail textarea')), 1`);
    await ev(`(() => { const t = document.querySelector('.detail textarea'); t.style.height = '70px'; t.style.minHeight = '0'; return 1; })()`);
    await shot('gui-secret-edit.png', { title: 'Write the secret: free text, here a user and a password', press: button('Save') });
    await click('Generate...');
    await until(`document.querySelector('.pop')`, 'the generate menu');
    await sleep(400);
    await shot('gui-generate.png', { title: 'Generate...: a strong random password for the secret' });
    await ev(`document.body.dispatchEvent(new MouseEvent('mousedown', { bubbles: true })), 1`);
    await sleep(300);
    await click('Save');
    await until(`!${button('Save')} || ${button('Save')}.disabled`, 'the save');
    await sleep(500);
    const search = `[...document.querySelectorAll('input')].find((i) => i.offsetParent && i.type === 'text')`;
    await type(search, 'org');
    await sleep(400);
    await ev(`${item('example.org')}.click(), 1`);
    await click('Show');
    await ev(`typeof note === 'function' && note(''), 1`);
    await sleep(500);
    await shot('gui-secret-show.png', { title: 'Find it by name, then show it on demand', press: button('Hide') });
    await click('Copy...');
    await until(`document.querySelector('.pop')`, 'the copy menu');
    await sleep(400);
    await shot('gui-secret-copy.png', { title: 'Copy...: the value of one line, the clipboard is cleared after 20 s', press: button('Copy...') });
    await ev(`document.body.dispatchEvent(new MouseEvent('mousedown', { bubbles: true })), 1`);
    await sleep(300);
    await click('QR code...');
    await until(`document.querySelector('.pop')`, 'the field menu');
    await ev(`[...document.querySelectorAll('.pop div')].find((d) => d.textContent === 'pass:').click(), 1`);
    await until(`document.querySelector('canvas.qrcanvas')`, 'the QR code');
    await sleep(400);
    await shot('gui-secret-qr.png', { title: 'QR code of a line, to scan it with a phone (nothing is written anywhere)', press: button('QR code...') });
    await click('Hide QR');
  }],

  // Many secrets at once, from the sample csv of the manual (assets/examples/secrets.csv): the import, then the tree made of the `/` in
  // the names, then a search.
  ['secrets-many', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Secrets')}.click(), 1`);
    await sleep(400);
    const addbar = `document.querySelector('.addbar')`;
    await click('Import secrets', addbar);
    await until(`document.querySelector('.secretspanel input')`, 'the import panel');
    await type(`document.querySelector('.secretspanel input')`, '~/Documents/more-secrets.csv');
    await sleep(400);
    await shot('gui-secrets-import.png', { title: 'Import secrets: a csv with the name and the text of each secret', press: button('Import', `document.querySelector('.secretspanel')`) });
    await click('Import', `document.querySelector('.secretspanel')`);
    await until(`/Imported \\d+ secret/.test(document.body.innerText)`, 'the import');
    await sleep(400);
    await click('Close');
    const search = `[...document.querySelectorAll('input')].find((i) => i.offsetParent && i.type === 'text')`;
    await type(search, '');
    await sleep(400);
    for (const group of ['web', 'forum', 'bank', 'wifi']) {
      await ev(`${item(group)}.click(), 1`);
      await sleep(250);
    }
    await shot('gui-secrets-tree.png', { title: 'A / in a name makes a group: the secrets are a tree' });
    await type(search, 'git');
    await sleep(500);
    await shot('gui-secrets-search.png', { title: 'Search by name: the tree opens on the matches' });
    await type(search, '');
    await sleep(300);
  }],

  ['secrets-csv', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Secrets')}.click(), 1`);
    await sleep(400);
    const addbar = `document.querySelector('.addbar')`;
    await click('Export secrets', addbar);
    await until(`document.querySelector('.secretspanel input')`, 'the export panel');
    await type(`document.querySelector('.secretspanel input')`, '~/Documents/secrets.csv');
    await sleep(400);
    await shot('gui-secrets-export.png', { title: 'Export secrets: the file is NOT encrypted', press: button('Export, UNENCRYPTED') });
    await click('Export, UNENCRYPTED');
    await until(`/written, UNENCRYPTED/.test(document.body.innerText)`, 'the export');
    await click('Import secrets', addbar);
    await until(`document.querySelector('.secretspanel input')`, 'the import panel');
    await type(`document.querySelector('.secretspanel input')`, '~/Documents/secrets.csv');
    await sleep(400);
    await click('Import', `document.querySelector('.secretspanel')`);
    await until(button('Overwrite and import'), 'the overwrite question');
    await sleep(400);
    await shot('gui-secrets-overwrite.png', { title: 'Secrets that already exist are only overwritten if you say so', press: button('Overwrite and import') });
    await click('Overwrite and import');
    await until(`/Imported \\d+ secret/.test(document.body.innerText)`, 'the import');
    await sleep(400);
    await click('Close');
  }],

  // The pictures of the front page's left column: the screen that opens or creates a luggage, and a secret on screen. No arrows.
  ['hero', async ({ click, until, ev, sleep, shot, button, tab, item, send }) => {
    const toggle = `document.querySelector('.switchbtn')`;
    await ev(`${toggle}.click(), 1`);
    await click('Open or create a luggage...');
    await until(button('Create luggage'), 'the front page');
    await sleep(500);
    await shot('gui-hero-open.png', { title: 'Open or create a luggage' });
    await ev(`${toggle}.click(), 1`);
    await until(`document.querySelector('.luggagemenu .menupick')`, 'the list of open luggages');
    await ev(`[...document.querySelectorAll('.menupick')].find((b) => b.textContent.includes('luggage.lug')).click(), 1`);
    await until(`document.querySelector('.tabs')`, 'the luggage again');
    await ev(`${tab('Secrets')}.click(), 1`);
    await sleep(500);
    await ev(`${item('example.org')}.click(), 1`);
    await click('Show');
    await ev(`typeof note === 'function' && note(''), 1`);
    // a narrower window, so that this picture and the first one fit side by side on the front page
    await send('Emulation.setDeviceMetricsOverride', { width: 780, height: 860, deviceScaleFactor: 1, mobile: false });
    await sleep(900);
    await shot('gui-hero-secret.png', { title: 'A secret, shown on demand' });
    await send('Emulation.setDeviceMetricsOverride', { width: 1100, height: 860, deviceScaleFactor: 1, mobile: false });
    await sleep(300);
  }],

  ['files', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Files')}.click(), 1`);
    await sleep(500);
    const addbar = `document.querySelector('.addbar')`;
    await click('Files', addbar);
    await until(`document.querySelector('.importlist')`, 'the import panel');
    await sleep(500);
    await shot('gui-files-import.png', { title: 'Import files: pick them, then choose the folder inside the luggage', press: button('Import') });
    await click('Import');
    await until(item('cryptoluggage.png'), 'the imported picture', 60000);
    await sleep(500);
    await click('Dir', addbar);
    await until(`document.querySelector('.importlist')`, 'the folder import panel');
    await sleep(500);
    await shot('gui-files-dir.png', { title: 'Import a folder: it keeps its structure inside the luggage', press: button('Import') });
    await click('Import');
    await until(item('archive'), 'the imported folder', 60000);
    await sleep(500);
    for (const folder of ['archive', 'contracts', 'photos']) {
      await ev(`${item(folder)}.click(), 1`);
      await sleep(300);
    }
    await shot('gui-files-tree.png', { title: 'The files are a tree of folders: click a folder to open it' });
    const filesearch = `[...document.querySelectorAll('input')].find((i) => i.offsetParent && i.type === 'text')`;
    await type(filesearch, 'lease');
    await sleep(500);
    await shot('gui-files-search.png', { title: 'Search by name: the folders that hold a match open' });
    await type(filesearch, '');
    await sleep(400);
    await ev(`${item('cryptoluggage.png')}.click(), 1`);
    await click('Display');
    await until(`document.querySelector('.previewbox img') && document.querySelector('.previewbox img').complete`, 'the picture');
    await ev(`typeof note === 'function' && note(''), 1`);
    await sleep(500);
    await shot('gui-files-display.png', { title: 'View a file without writing it to disk', press: button('Hide') });
    await shot('gui-files-extract.png', { title: 'Take a file out: Extract file writes the decrypted copy where you choose', press: button('Extract file...') });
    await ev(`${item('notes.txt')}.click(), 1`);
    await click('Delete');
    await sleep(700);
    await shot('gui-files-delete.png', { title: 'Delete asks first', press: button('Delete') });
    await click('Delete');
    await until(`!(${item('notes.txt')})`, 'the file to be gone');
    await sleep(400);
    await ev(`${item('/ (root)')}.click(), 1`);
    await until(button('Extract directory...'), 'the root folder');
    await sleep(400);
    await shot('gui-files-root.png', { title: 'The root is a folder like any other: select it to extract everything', press: button('Extract directory...') });
  }],

  ['passphrase', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Keyslots')}.click(), 1`);
    await sleep(500);
    await ev(`${item('we:tb:ra:in')}.click(), 1`);
    await until(button('Change passphrase...'), 'the passphrase slot');
    await sleep(400);
    await shot('gui-pass-slot.png', { title: 'Select the passphrase keyslot', press: button('Change passphrase...') });
    await click('Change passphrase...');
    await until(`document.querySelector('input[type=password]')`, 'the new passphrase prompt');
    await type(`document.querySelector('input[type=password]')`, 'new horse battery');
    await sleep(400);
    await shot('gui-pass-change.png', { title: 'Type the new passphrase, then again to confirm it', press: button('Next') });
    await enter(`document.querySelector('input[type=password]')`);
    await sleep(500);
    await type(`document.querySelector('input[type=password]')`, 'new horse battery');
    await enter(`document.querySelector('input[type=password]')`);
    await until(`/Passphrase changed/.test(document.body.innerText)`, 'the change', 120000);
    await sleep(400);
    await click('Back').catch(() => {});
    await sleep(300);
    await click('Add keyslot');
    await until(button('Passphrase'), 'the kinds');
    await click('Passphrase');
    await until(`document.querySelector('input[type=password]')`, 'the second passphrase prompt');
    await type(`document.querySelector('input[type=password]')`, 'second horse staple');
    await enter(`document.querySelector('input[type=password]')`);
    await sleep(500);
    await type(`document.querySelector('input[type=password]')`, 'second horse staple');
    await enter(`document.querySelector('input[type=password]')`);
    await until(`/Enrolled keyslot/.test(document.body.innerText)`, 'the second passphrase slot', 120000);
    await sleep(500);
    await shot('gui-pass-added.png', { title: 'Two passphrase keyslots: either opens the luggage' });
    await ev(`(() => { const r = [...document.querySelectorAll('.list .item')].filter((x) => /passphrase/i.test(x.textContent)); r[r.length - 1].click(); return 1; })()`);
    await until(button('Remove'), 'the Remove button');
    await click('Remove');
    await sleep(700);
    await dump('remove asks');
    await shot('gui-key-remove.png', { title: 'Remove asks first: whatever that keyslot held no longer opens the luggage' });
    await click('Cancel');
    await sleep(400);
  }],

  ['sign', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Signatures')}.click(), 1`);
    await sleep(500);
    await click('Sign', `document.querySelector('.sigactions')`);
    await until(`document.querySelector('.sigform input')`, 'the sign form');
    await type(`document.querySelectorAll('.sigform input')[0]`, '~/Documents/report.txt');
    await sleep(300);
    await dump('sign form');
    await shot('gui-sign-form.png', { title: 'Sign a file with the luggage\'s identity', press: button('Sign', `document.querySelector('.sigform')`) });
    await click('Sign', `document.querySelector('.sigform')`);
    await until(`document.querySelector('.sigresult')`, 'the signature', 120000);
    await sleep(500);
    await dump('signed');
    await shot('gui-sign-done.png', { title: 'The signature is written next to it; anyone can verify it with just the luggage file' });
    await click('Verify', `document.querySelector('.sigactions')`);
    await until(`document.querySelector('.sigform input')`, 'the verify form');
    await type(`document.querySelectorAll('.sigform input')[0]`, '~/Documents/report.txt');
    await sleep(300);
    await click('Verify', `document.querySelector('.sigform')`);
    await until(`document.querySelector('.sigresult') && document.querySelector('.sigresult').textContent.trim()`, 'the verdict', 120000);
    await sleep(500);
    await dump('verified');
    await shot('gui-verify-done.png', { title: 'Verify: the file and its signature are checked against the luggage\'s identity' });
  }],

  // Space efficiency: delete the picture imported by the files stage, so that the file has room to give back, then compact.
  ['compact', async ({ click, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Files')}.click(), 1`);
    await sleep(500);
    await ev(`${item('cryptoluggage.png')}.click(), 1`);
    await click('Delete');
    await sleep(700);
    await click('Delete');
    await until(`!(${item('cryptoluggage.png')})`, 'the picture to be gone');
    await sleep(500);
    await ev(`${tab('Keyslots')}.click(), 1`);
    await until(button('Compact'), 'the Compact button');
    await sleep(400);
    await shot('gui-compact.png', { title: 'Space efficiency: Compact rewrites the file without the room that deleted things left', press: button('Compact') });
    await click('Compact');
    await until(`/Compacted:/.test(document.body.innerText)`, 'the compaction', 120000);
    await sleep(500);
    await shot('gui-compact-done.png', { title: 'The file is smaller again' });
  }],

  ['fido', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Keyslots')}.click(), 1`);
    await sleep(400);
    await click('Add keyslot');
    await until(button('FIDO2 key (touch + PIN)'), 'the kinds');
    await sleep(400);
    await click('FIDO2 key (touch + PIN)');
    await until(button('Confirm'), 'the warning');
    await sleep(500);
    await shot('gui-fido-warning.png', { title: 'The warning says what opening will need', press: button('Confirm') });
    await click('Confirm');
    await until(`document.querySelector('input[type=password]')`, 'the PIN prompt');
    await type(`document.querySelector('input[type=password]')`, '1234');
    await sleep(500);
    await ev(`(() => { const a = document.querySelector('.openlock'); if (a) a.style.fontSize = (parseFloat(getComputedStyle(a).fontSize) * 0.62) + 'px'; return 1; })()`);   // a shorter padlock: nothing of the page behind the dialog is cut
    await shot('gui-fido-pin.png', { title: 'Touch the key when it asks, and give its PIN', press: button('OK') });
    await enter(`document.querySelector('input[type=password]')`);
    await until(`/Enrolled keyslot/.test(document.body.innerText)`, 'the key slot', 90000);
    await sleep(500);
    await shot('gui-fido-added.png', { title: 'The luggage now also opens with the key' });
    await click('luggage.lug');
    await click('Lock luggage.lug');
    await until(button('Open luggage.lug'), 'the recent list');
    await click('Open luggage.lug');
    await until(button('FIDO2 key (touch + PIN)'), 'the ways to unlock', 60000);
    await sleep(500);
    await shot('gui-fido-unlock.png', { title: 'Opening: choose the key instead of the passphrase', press: button('FIDO2 key (touch + PIN)') });
    await click('FIDO2 key (touch + PIN)');
    await until(`document.querySelector('input[type=password]')`, 'the PIN prompt of the unlock', 60000);
    await sleep(600);
    await shot('gui-fido-unlock-pin.png', { title: 'Touch the key, and give its PIN', press: button('Unlock') });
    await type(`document.querySelector('input[type=password]')`, '1234');
    await enter(`document.querySelector('input[type=password]')`);
    await until(`document.querySelector('.tabs')`, 'the opened luggage', 90000);
    await sleep(500);
  }],

  ['tpm', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Keyslots')}.click(), 1`);
    await sleep(400);
    await click('Add keyslot');
    await until(button('TPM (machine)'), 'the kinds');
    await sleep(400);
    await shot('gui-tpm-kinds.png', { title: 'Add a keyslot: the TPM kinds', press: button('TPM (machine)') });
    await click('TPM (machine)');
    await sleep(800);
    await shot('gui-tpm-warning.png', { title: 'The warning says what this binding means', press: button('Confirm') });
    await click('Confirm');
    await until(`/Enrolled keyslot/.test(document.body.innerText)`, 'the TPM keyslot', 90000);
    await sleep(500);
    await shot('gui-tpm-added.png', { title: 'The luggage now also opens with this machine\'s TPM' });
    await click('luggage.lug');
    await click('Lock luggage.lug');
    await until(button('Open luggage.lug'), 'the recent list');
    await sleep(500);
    await shot('gui-tpm-reopen.png', { title: 'Lock it, then open it again', press: button('Open luggage.lug') });
    await click('Open luggage.lug');
    await until(`document.querySelector('.tabs')`, 'the opened luggage', 90000);
    await sleep(600);
    await shot('gui-tpm-opened.png', { title: 'Open, without typing anything' });
  }],

  // Several luggages open at once (after the others: it adds a second luggage and leaves the front page on screen).
  ['multi', async ({ click, type, enter, until, ev, sleep, shot, button, dump, LUGGAGE_PASSPHRASE }) => {
    const toggle = `document.querySelector('.switchbtn')`;
    await ev(`${toggle}.click(), 1`);
    await click('Open or create a luggage...');
    await until(button('Create luggage'), 'the front page');
    await click('Create luggage');
    await type(`document.querySelectorAll('input.mono')[0]`, '~/Documents');
    await type(`document.querySelectorAll('input.mono')[1]`, 'work.lug');
    await sleep(800);
    await click('Passphrase');
    await type(`document.querySelectorAll('.firstdetail input')[0]`, LUGGAGE_PASSPHRASE);
    await type(`document.querySelectorAll('.firstdetail input')[1]`, LUGGAGE_PASSPHRASE);
    await sleep(600);
    await click('Create luggage');
    await until(button('Open work.lug'), 'the open button', 120000);
    await click('Open work.lug');
    await until(`document.querySelector('input[type=password]')`, 'the unlock view');
    await type(`document.querySelector('input[type=password]')`, LUGGAGE_PASSPHRASE);
    await enter(`document.querySelector('input[type=password]')`);
    await until(`document.querySelector('.tabs')`, 'the opened luggage', 120000);
    await sleep(600);
    await ev(`${toggle}.click(), 1`);
    await until(`document.querySelector('.luggagemenu .menurow')`, 'the list of open luggages');
    await sleep(400);
    await shot('gui-multi-list.png', { title: 'Two luggages open: click a name to switch, the padlock locks only that one', press: toggle });
    await click('Open or create a luggage...');
    await until(button('Create luggage'), 'the front page');
    await sleep(500);
    await shot('gui-multi-front.png', { title: 'On the front page the button counts what is open and takes you back', press: toggle });
  }],

];
