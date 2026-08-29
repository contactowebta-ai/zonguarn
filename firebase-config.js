/**
 * Configuración WEB de Firebase (cliente).
 *
 * El snippet de Go (`firebase.NewApp` + `serviceAccountKey.json`) es el
 * Admin SDK de servidor. Esa llave da control total del proyecto y NUNCA
 * debe pegarse en HTML ni servirse al navegador.
 *
 * Pegue aquí los valores de:
 * Firebase Console → Configuración del proyecto → Tus apps → App web.
 */

export const firebaseConfig = {
  apiKey: "AIzaSyCdco1TKOP3hE11BTN5IA6RwdgH8pOfLFE",
  authDomain: "zonguarn.firebaseapp.com",
  projectId: "zonguarn",
  storageBucket: "zonguarn.firebasestorage.app",
  messagingSenderId: "777860500436",
  appId: "1:777860500436:web:2356e43b10673a90f5a441",
  measurementId: "G-RYDE86B94P"
};
export function isFirebaseConfigured() {
  // Simplemente verifica que la apiKey y el projectId tengan algún valor asignado
  return Boolean(firebaseConfig.apiKey && firebaseConfig.projectId);
}
