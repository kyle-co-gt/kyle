const errorMessages = {
  'auth/email-already-in-use': 'Este correo ya está registrado.',
  'auth/invalid-email': 'El correo electrónico no es válido.',
  'auth/weak-password': 'La contraseña no cumple los requisitos de seguridad.',
  'auth/invalid-credential': 'Correo o contraseña incorrectos.',
  'auth/user-disabled': 'Esta cuenta está deshabilitada.',
  'auth/too-many-requests': 'Demasiados intentos. Intenta de nuevo más tarde.',
  'auth/popup-closed-by-user': 'Se cerró la ventana de Google sin completar el acceso.',
  'auth/popup-blocked': 'El navegador bloqueó la ventana de Google.',
  'auth/operation-not-allowed': 'Este método de acceso no está habilitado en Firebase.',
  'auth/unauthorized-domain': 'Este dominio no está autorizado en Firebase Authentication.',
  'auth/network-request-failed': 'No hay conexión con el servicio. Revisa tu internet.',
  'permission-denied': 'Acceso a Firestore denegado. Comprueba las reglas en Firebase DEV.',
  'unavailable': 'Firestore no está disponible. Intenta nuevamente.',
  'already-exists': 'Esta cuenta ya tiene modalidad asignada.',
  'functions/failed-precondition': 'Esta cuenta ya tiene modalidad o requiere revisión de registro.',
  'functions/resource-exhausted': 'No hay IDs disponibles. Contacta a soporte.',
  'functions/unavailable': 'No se pudo conectar al servicio de registro. Intenta nuevamente.',
}

export { errorMessages }
