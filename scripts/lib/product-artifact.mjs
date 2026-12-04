export function isProductArtifact(fileName, { packageName, productName }) {
  const file = fileName.toLowerCase();
  return [packageName, productName].some(name => {
    const prefix = name.toLowerCase();
    return file.startsWith(`${prefix}-`) || file.startsWith(`${prefix}_`);
  });
}
