'use strict';
// The stages of the front page, in order (they share one GUI session). Each is [name, async (ctx) => ...];
// ctx.shot(file, { title, marks }) saves a picture and where to look in it.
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
    await shot('gui-create-form.png', {
      title: 'Create luggage: choose where and how it unlocks',
      marks: [{ at: [`document.querySelectorAll('input.mono')[0]`, `document.querySelectorAll('input.mono')[1]`], label: 'Folder and file name' },
              { at: [`document.querySelectorAll('.firstdetail input')[0]`, `document.querySelectorAll('.firstdetail input')[1]`], label: 'The passphrase, typed twice' },
              { at: button('Create luggage'), label: 'Create it' }] });
    await click('Create luggage');
    await until(button('Open vault.lug'), 'the open button', 120000);
    await sleep(500);
    await shot('gui-create-done.png', {
      title: 'Created; open it once to prove the passphrase works',
      marks: [{ at: button('Open vault.lug'), label: 'Open the new luggage' }] });
    await click('Open vault.lug');
    await until(`document.querySelector('input[type=password]')`, 'the unlock view');
    await type(`document.querySelector('input[type=password]')`, LUGGAGE_PASSPHRASE);
    await shot('gui-create-unlock.png', {
      title: 'Unlock it with the passphrase',
      marks: [{ at: `document.querySelector('input[type=password]')`, label: 'The passphrase' }, { at: button('Unlock'), label: 'Unlock' }] });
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
    await shot('gui-secret-edit.png', {
      title: 'Write the secret: free text, here a user and a password',
      marks: [{ at: `document.querySelector('.detail textarea')`, label: 'The secret, as text' }, { at: button('Save'), label: 'Save it' }] });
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
    await shot('gui-secret-show.png', {
      title: 'Find it by name, then show it on demand',
      marks: [{ at: search, label: 'Search by name' }, { at: button('Hide'), label: 'Show / hide the text' },
              { at: `document.querySelector('.secretview, .detail textarea')`, label: 'The secret, "user:" and "pass:" copyable' }] });
  }],

  ['files', async ({ click, type, enter, until, ev, sleep, shot, button, tab, item, dump }) => {
    await ev(`${tab('Files')}.click(), 1`);
    await sleep(500);
    const addbar = `document.querySelector('.addbar')`;
    await click('Files', addbar);
    await until(`document.querySelector('.importlist')`, 'the import panel');
    await sleep(500);
    await shot('gui-files-import.png', {
      title: 'Import files: pick them, then choose the folder inside the luggage',
      marks: [{ at: `document.querySelector('.importlist')`, label: 'What will be imported' },
              { at: `document.querySelector('select.importdest')`, label: 'Where in the luggage' },
              { at: button('Import'), label: 'Import them' }] });
    await click('Import');
    await until(item('cryptoluggage.png'), 'the imported picture', 60000);
    await sleep(500);
    await ev(`${item('cryptoluggage.png')}.click(), 1`);
    await click('Display');
    await until(`document.querySelector('.previewbox img') && document.querySelector('.previewbox img').complete`, 'the picture');
    await ev(`typeof note === 'function' && note(''), 1`);
    await sleep(500);
    await shot('gui-files-display.png', {
      title: 'View a file without writing it to disk',
      marks: [{ at: item('cryptoluggage.png'), label: 'The stored picture' }, { at: `document.querySelector('.previewbox')`, label: 'Shown here, from memory' }] });
    await ev(`${item('notes.txt')}.click(), 1`);
    await click('Delete');
    await sleep(700);
    await shot('gui-files-delete.png', {
      title: 'Delete asks first',
      marks: [{ at: button('Delete'), label: 'Confirm the deletion' }] });
    await click('Delete');
    await until(`!(${item('notes.txt')})`, 'the file to be gone');
    await sleep(400);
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
    await shot('gui-fido-warning.png', {
      title: 'The warning says what opening will need',
      marks: [{ at: `document.querySelector('.asktext')`, label: 'What the key slot means' }, { at: button('Confirm'), label: 'Confirm' }] });
    await click('Confirm');
    await until(`document.querySelector('input[type=password]')`, 'the PIN prompt');
    await type(`document.querySelector('input[type=password]')`, '1234');
    await sleep(500);
    await shot('gui-fido-pin.png', {
      title: 'Touch the key when it asks, and give its PIN',
      marks: [{ at: `document.querySelector('input[type=password]')`, label: 'The security key\'s own PIN' }] });
    await enter(`document.querySelector('input[type=password]')`);
    await until(`/Enrolled keyslot/.test(document.body.innerText)`, 'the key slot', 90000);
    await sleep(500);
    await shot('gui-fido-added.png', {
      title: 'The luggage now also opens with the key',
      marks: [{ at: `[...document.querySelectorAll('.list .item, .list .row')].find((x) => /fido/.test(x.textContent))`, label: 'The new key slot' }] });
    await click('vault.lug');
    await click('Lock vault.lug');
    await until(button('Open vault.lug'), 'the recent list');
    await click('Open vault.lug');
    await until(button('FIDO2 key (touch + PIN)'), 'the ways to unlock', 60000);
    await sleep(500);
    await shot('gui-fido-unlock.png', {
      title: 'Opening: choose the key instead of the passphrase',
      marks: [{ at: button('FIDO2 key (touch + PIN)'), label: 'Open with the key' }] });
    await click('FIDO2 key (touch + PIN)');
    await until(`document.querySelector('input[type=password]')`, 'the PIN prompt of the unlock', 60000);
    await sleep(600);
    await shot('gui-fido-unlock-pin.png', {
      title: 'Touch the key, and give its PIN',
      marks: [{ at: `document.querySelector('input[type=password]')`, label: 'The key\'s PIN' }] });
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
    await shot('gui-tpm-kinds.png', {
      title: 'Add a keyslot: the TPM kinds',
      marks: [{ at: [button('TPM (machine)'), button('TPM (OS)'), button('TPM (session)')], label: 'Machine, OS or session binding' }] });
    await click('TPM (machine)');
    await sleep(800);
    await shot('gui-tpm-warning.png', {
      title: 'The warning says what this binding means',
      marks: [{ at: `document.querySelector('.asktext')`, label: 'What unlocking without a passphrase means' }, { at: button('Confirm'), label: 'Confirm' }] });
    await click('Confirm');
    await until(`/Enrolled keyslot/.test(document.body.innerText)`, 'the TPM keyslot', 90000);
    await sleep(500);
    await shot('gui-tpm-added.png', {
      title: 'The luggage now also opens with this machine\'s TPM',
      marks: [{ at: `[...document.querySelectorAll('.list .item, .list .row')].find((x) => /tpm/.test(x.textContent))`, label: 'The new TPM keyslot' }] });
    await click('vault.lug');
    await click('Lock vault.lug');
    await until(button('Open vault.lug'), 'the recent list');
    await sleep(500);
    await shot('gui-tpm-reopen.png', {
      title: 'Lock it, then open it again',
      marks: [{ at: button('Open vault.lug'), label: 'No passphrase to type: the TPM opens it' }] });
    await click('Open vault.lug');
    await until(`document.querySelector('.tabs')`, 'the opened luggage', 90000);
    await sleep(600);
    await shot('gui-tpm-opened.png', {
      title: 'Open, without typing anything',
      marks: [{ at: `[...document.querySelectorAll('.list .item, .list .row')].find((x) => /tpm/.test(x.textContent))`, label: 'Opened with this slot' }] });
  }],

];
