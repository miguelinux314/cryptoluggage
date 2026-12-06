'use strict';
// The stages of the front page, in order (they share one GUI session). Each is [name, async (ctx) => ...];
// ctx.shot(file, { title, press }) saves a picture and, when one button is pushed at that step, where it is.
module.exports = [
  ['create', async ({ click, type, enter, until, ev, sleep, shot, button, dump, LUGGAGE_PASSPHRASE }) => {
    await click('Create luggage');
    await type(`document.querySelectorAll('input.mono')[0]`, '~/Documents');
    await type(`document.querySelectorAll('input.mono')[1]`, 'vault.lug');
    await sleep(800);
    await click('Passphrase');
    await type(`document.querySelectorAll('.firstdetail input')[0]`, LUGGAGE_PASSPHRASE);
    await type(`document.querySelectorAll('.firstdetail input')[1]`, LUGGAGE_PASSPHRASE);
    await sleep(600);
    await shot('gui-create-form.png', { title: 'Create luggage: choose where and how it unlocks', press: button('Create luggage') });
    await click('Create luggage');
    await until(button('Open vault.lug'), 'the open button', 120000);
    await sleep(500);
    await shot('gui-create-done.png', { title: 'Created; open it once to prove the passphrase works', press: button('Open vault.lug') });
    await click('Open vault.lug');
    await until(`document.querySelector('input[type=password]')`, 'the unlock view');
    await type(`document.querySelector('input[type=password]')`, LUGGAGE_PASSPHRASE);
    await shot('gui-create-unlock.png', { title: 'Unlock it with the passphrase', press: button('Unlock') });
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
    await shot('gui-secret-edit.png', { title: 'Write the secret: free text, here a user and a password', press: button('Save') });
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
    await ev(`${item('cryptoluggage.png')}.click(), 1`);
    await click('Display');
    await until(`document.querySelector('.previewbox img') && document.querySelector('.previewbox img').complete`, 'the picture');
    await ev(`typeof note === 'function' && note(''), 1`);
    await sleep(500);
    await shot('gui-files-display.png', { title: 'View a file without writing it to disk', press: button('Hide') });
    await shot('gui-files-extract.png', { title: 'Take a file out: Extract writes the decrypted copy where you choose', press: button('Extract...') });
    await ev(`${item('notes.txt')}.click(), 1`);
    await click('Delete');
    await sleep(700);
    await shot('gui-files-delete.png', { title: 'Delete asks first', press: button('Delete') });
    await click('Delete');
    await until(`!(${item('notes.txt')})`, 'the file to be gone');
    await sleep(400);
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
    await shot('gui-fido-pin.png', { title: 'Touch the key when it asks, and give its PIN', press: button('OK') });
    await enter(`document.querySelector('input[type=password]')`);
    await until(`/Enrolled keyslot/.test(document.body.innerText)`, 'the key slot', 90000);
    await sleep(500);
    await shot('gui-fido-added.png', { title: 'The luggage now also opens with the key' });
    await click('vault.lug');
    await click('Lock vault.lug');
    await until(button('Open vault.lug'), 'the recent list');
    await click('Open vault.lug');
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
    await click('vault.lug');
    await click('Lock vault.lug');
    await until(button('Open vault.lug'), 'the recent list');
    await sleep(500);
    await shot('gui-tpm-reopen.png', { title: 'Lock it, then open it again', press: button('Open vault.lug') });
    await click('Open vault.lug');
    await until(`document.querySelector('.tabs')`, 'the opened luggage', 90000);
    await sleep(600);
    await shot('gui-tpm-opened.png', { title: 'Open, without typing anything' });
  }],

];
