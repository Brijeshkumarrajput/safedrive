export async function pickUsbDrive() {
  return await window.showDirectoryPicker({ mode: 'readwrite' });
}

export async function getSafeDriveFolder(rootHandle, create = false) {
  return await rootHandle.getDirectoryHandle('.safedrive', { create });
}

export async function getFilesFolder(safeDriveHandle, create = false) {
  return await safeDriveHandle.getDirectoryHandle('files', { create });
}

export async function writeTextFile(dirHandle, filename, contentString) {
  const fileHandle = await dirHandle.getFileHandle(filename, { create: true });
  const writable = await fileHandle.createWritable();
  await writable.write(contentString);
  await writable.close();
}

export async function readTextFile(dirHandle, filename) {
  const fileHandle = await dirHandle.getFileHandle(filename);
  const file = await fileHandle.getFile();
  return await file.text();
}

export async function fileExists(dirHandle, filename) {
  try {
    await dirHandle.getFileHandle(filename);
    return true;
  } catch {
    return false;
  }
}

export async function deleteFile(dirHandle, filename) {
  try {
    await dirHandle.removeEntry(filename);
  } catch {
    // Ignore if already removed
  }
}

export async function verifyDriveAccessible(safeDriveHandle) {
  try {
    const perm = await safeDriveHandle.queryPermission({ mode: 'readwrite' });
    if (perm !== 'granted') return false;
    await safeDriveHandle.getFileHandle('manifest.json');
    return true;
  } catch {
    return false;
  }
}
