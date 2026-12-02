import type { BundledLocale } from './types'

export interface BitwardenProjectAccessCopy {
  items: string
  vault: string
  chooseVault: string
  personal: string
  folder: string
  allFolders: string
  apply: string
  sourceHelp: string
  sourceWarning: string
  noProjects: string
  search: string
  sync: string
  project: string
  choose: string
  testAccess: string
  testing: string
  testHelp: string
  testPassed: string
  testFailed: string
  stage: string
  empty: string
  unavailable: string
  failed: string
}

export const bitwardenProjectAccessCopy: Record<BundledLocale, BitwardenProjectAccessCopy> = {
  en: {
    testAccess: 'Test access',
    testing: 'Testing…',
    testHelp: 'Diagnostic only: this does not verify credentials with an external service.',
    testPassed: 'Local diagnostic passed. No external service was contacted.',
    testFailed: 'Local diagnostic failed. Try again.',

    items: 'Available items',
    vault: 'Bitwarden vault',
    chooseVault: 'Choose a Bitwarden vault',
    personal: 'My vault (personal)',
    folder: 'Shared folder',
    allFolders: 'All shared folders',
    apply: 'Apply source',
    sourceHelp:
      'Sync metadata to discover vaults, then explicitly choose and apply a source. Personal vault items are never included by default.',
    sourceWarning:
      'Changing the Bitwarden source clears all staged grants for every Hermes project. Apply this source?',
    noProjects: 'No Hermes projects yet. Add a project in Workspace.',

    search: 'Search Bitwarden items',
    failed: 'Could not update Bitwarden project access. Try again.',
    unavailable: 'Update the connected backend to manage Bitwarden project access.',
    sync: 'Sync metadata',
    project: 'Hermes project',
    choose: 'Choose a project',
    stage:
      'Grants support local diagnostics and separately enabled secret commands. Browser login access is separate. Secret values are not shown here.',
    empty: 'No cached items. Unlock Bitwarden and sync metadata to get started.'
  },
  fr: {
    testAccess: 'Tester l’accès',
    testing: 'Test en cours…',
    testHelp: 'Diagnostic uniquement : les identifiants ne sont pas vérifiés auprès d’un service externe.',
    testPassed: 'Diagnostic local réussi. Aucun service externe n’a été contacté.',
    testFailed: 'Échec du diagnostic local. Réessayez.',

    items: 'Éléments disponibles',
    vault: 'Coffre Bitwarden',
    chooseVault: 'Choisir un coffre Bitwarden',
    personal: 'Mon coffre (personnel)',
    folder: 'Dossier partagé',
    allFolders: 'Tous les dossiers partagés',
    apply: 'Appliquer la source',
    sourceHelp:
      'Synchronisez les métadonnées, puis choisissez et appliquez une source. Le coffre personnel est exclu par défaut.',
    sourceWarning:
      'Changer de source Bitwarden efface tous les accès préparés pour tous les projets Hermes. Appliquer cette source ?',
    noProjects: 'Aucun projet Hermes. Ajoutez un projet dans Workspace.',

    search: 'Rechercher des éléments Bitwarden',
    failed: 'Impossible de mettre à jour l’accès Bitwarden au projet. Réessayez.',
    unavailable: 'Mettez à jour le serveur connecté pour gérer l’accès Bitwarden aux projets.',
    sync: 'Synchroniser les métadonnées',
    project: 'Projet Hermes',
    choose: 'Choisir un projet',
    stage:
      'Les accès permettent les diagnostics locaux et les commandes secrètes activées séparément. L’accès aux connexions du navigateur est distinct. Les valeurs secrètes ne sont pas affichées ici.',
    empty: 'Aucun élément en cache. Déverrouillez Bitwarden et synchronisez les métadonnées pour commencer.'
  },
  de: {
    testAccess: 'Zugriff testen',
    testing: 'Test läuft…',
    testHelp: 'Nur Diagnose: Zugangsdaten werden nicht bei einem externen Dienst geprüft.',
    testPassed: 'Lokale Diagnose bestanden. Es wurde kein externer Dienst kontaktiert.',
    testFailed: 'Lokale Diagnose fehlgeschlagen. Versuche es erneut.',

    items: 'Verfügbare Einträge',
    vault: 'Bitwarden-Tresor',
    chooseVault: 'Bitwarden-Tresor auswählen',
    personal: 'Mein Tresor (persönlich)',
    folder: 'Geteilter Ordner',
    allFolders: 'Alle geteilten Ordner',
    apply: 'Quelle anwenden',
    sourceHelp:
      'Synchronisiere Metadaten, wähle dann eine Quelle und wende sie an. Persönliche Einträge sind standardmäßig ausgeschlossen.',
    sourceWarning:
      'Ein Quellenwechsel löscht alle vorbereiteten Freigaben für alle Hermes-Projekte. Diese Quelle anwenden?',
    noProjects: 'Noch keine Hermes-Projekte. Füge ein Projekt in Workspace hinzu.',

    search: 'Bitwarden-Einträge suchen',
    failed: 'Der Bitwarden-Projektzugriff konnte nicht aktualisiert werden. Versuche es erneut.',
    unavailable: 'Aktualisiere das verbundene Backend, um den Bitwarden-Projektzugriff zu verwalten.',
    sync: 'Metadaten synchronisieren',
    project: 'Hermes-Projekt',
    choose: 'Projekt auswählen',
    stage:
      'Freigaben unterstützen lokale Diagnosen und separat aktivierte Befehle mit Geheimnissen. Browser-Anmeldungen sind davon unabhängig. Geheime Werte werden hier nicht angezeigt.',
    empty: 'Keine zwischengespeicherten Einträge. Entsperre Bitwarden und synchronisiere die Metadaten.'
  },
  es: {
    testAccess: 'Probar acceso',
    testing: 'Probando…',
    testHelp: 'Solo diagnóstico: no verifica las credenciales con un servicio externo.',
    testPassed: 'Diagnóstico local superado. No se contactó con ningún servicio externo.',
    testFailed: 'El diagnóstico local falló. Inténtalo de nuevo.',

    items: 'Elementos disponibles',
    vault: 'Bóveda de Bitwarden',
    chooseVault: 'Elegir una bóveda de Bitwarden',
    personal: 'Mi bóveda (personal)',
    folder: 'Carpeta compartida',
    allFolders: 'Todas las carpetas compartidas',
    apply: 'Aplicar origen',
    sourceHelp:
      'Sincroniza los metadatos, luego elige y aplica un origen. La bóveda personal se excluye de forma predeterminada.',
    sourceWarning:
      'Cambiar el origen de Bitwarden borra todos los permisos preparados para todos los proyectos Hermes. ¿Aplicar este origen?',
    noProjects: 'Aún no hay proyectos Hermes. Añade un proyecto en Workspace.',

    search: 'Buscar elementos de Bitwarden',
    failed: 'No se pudo actualizar el acceso de Bitwarden al proyecto. Inténtalo de nuevo.',
    unavailable: 'Actualiza el servidor conectado para gestionar el acceso de Bitwarden a proyectos.',
    sync: 'Sincronizar metadatos',
    project: 'Proyecto Hermes',
    choose: 'Elegir un proyecto',
    stage:
      'Los permisos permiten diagnósticos locales y comandos con secretos habilitados por separado. El acceso a los inicios de sesión del navegador es independiente. Los valores secretos no se muestran aquí.',
    empty: 'No hay elementos en caché. Desbloquea Bitwarden y sincroniza los metadatos para empezar.'
  },
  ja: {
    testAccess: 'アクセスをテスト',
    testing: 'テスト中…',
    testHelp: '診断のみ：外部サービスで認証情報の有効性を確認するものではありません。',
    testPassed: 'ローカル診断に成功しました。外部サービスには接続していません。',
    testFailed: 'ローカル診断に失敗しました。再試行してください。',

    items: '利用可能な項目',
    vault: 'Bitwarden保管庫',
    chooseVault: 'Bitwarden保管庫を選択',
    personal: '自分の保管庫（個人用）',
    folder: '共有フォルダー',
    allFolders: 'すべての共有フォルダー',
    apply: '取得元を適用',
    sourceHelp: 'メタデータを同期し、取得元を明示的に選択して適用してください。個人用保管庫は既定では含まれません。',
    sourceWarning:
      'Bitwardenの取得元を変更すると、すべてのHermesプロジェクトで準備したアクセス権が削除されます。適用しますか？',
    noProjects: 'Hermesプロジェクトはまだありません。Workspaceで追加してください。',

    search: 'Bitwardenの項目を検索',
    failed: 'Bitwardenのプロジェクトアクセスを更新できませんでした。再試行してください。',
    unavailable: 'Bitwardenのプロジェクトアクセスを管理するには、接続先のバックエンドを更新してください。',
    sync: 'メタデータを同期',
    project: 'Hermesプロジェクト',
    choose: 'プロジェクトを選択',
    stage:
      'アクセス権はローカル診断と、別途有効化したシークレット使用コマンドに適用されます。ブラウザーのログイン権限とは別です。ここではシークレットの値は表示されません。',
    empty: 'キャッシュされた項目はありません。Bitwardenをロック解除し、メタデータを同期してください。'
  },
  zh: {
    testAccess: '测试访问',
    testing: '正在测试…',
    testHelp: '仅供诊断：不会向外部服务验证凭据。',
    testPassed: '本地诊断通过。未联系任何外部服务。',
    testFailed: '本地诊断失败。请重试。',

    items: '可用条目',
    vault: 'Bitwarden 保管库',
    chooseVault: '选择 Bitwarden 保管库',
    personal: '我的保管库（个人）',
    folder: '共享文件夹',
    allFolders: '所有共享文件夹',
    apply: '应用来源',
    sourceHelp: '同步元数据后，请明确选择并应用来源。默认不包含个人保管库条目。',
    sourceWarning: '更改 Bitwarden 来源将清除所有 Hermes 项目的暂存授权。应用此来源？',
    noProjects: '尚无 Hermes 项目。请在 Workspace 中添加项目。',

    search: '搜索 Bitwarden 条目',
    failed: '无法更新 Bitwarden 项目访问权限。请重试。',
    unavailable: '请更新连接的后端以管理 Bitwarden 项目访问权限。',
    sync: '同步元数据',
    project: 'Hermes 项目',
    choose: '选择项目',
    stage: '授权支持本地诊断和单独启用的机密使用命令。浏览器登录权限与此独立。此处不显示机密值。',
    empty: '没有缓存条目。请解锁 Bitwarden 并同步元数据。'
  },
  'zh-hant': {
    testAccess: '測試存取',
    testing: '測試中…',
    testHelp: '僅供診斷：不會向外部服務驗證憑證。',
    testPassed: '本機診斷通過。未聯絡任何外部服務。',
    testFailed: '本機診斷失敗。請重試。',

    items: '可用項目',
    vault: 'Bitwarden 保管庫',
    chooseVault: '選擇 Bitwarden 保管庫',
    personal: '我的保管庫（個人）',
    folder: '共用資料夾',
    allFolders: '所有共用資料夾',
    apply: '套用來源',
    sourceHelp: '同步中繼資料後，請明確選擇並套用來源。預設不包含個人保管庫項目。',
    sourceWarning: '變更 Bitwarden 來源將清除所有 Hermes 專案的暫存授權。套用此來源？',
    noProjects: '尚無 Hermes 專案。請在 Workspace 中新增專案。',

    search: '搜尋 Bitwarden 項目',
    failed: '無法更新 Bitwarden 專案存取權限。請重試。',
    unavailable: '請更新連線的後端以管理 Bitwarden 專案存取權限。',
    sync: '同步中繼資料',
    project: 'Hermes 專案',
    choose: '選擇專案',
    stage: '授權支援本機診斷和另行啟用的機密使用命令。瀏覽器登入權限與此獨立。此處不顯示機密值。',
    empty: '沒有快取項目。請解鎖 Bitwarden 並同步中繼資料。'
  },
  ar: {
    testAccess: 'اختبار الوصول',
    testing: 'جارٍ الاختبار…',
    testHelp: 'للتشخيص فقط: لا يتحقق من بيانات الاعتماد لدى خدمة خارجية.',
    testPassed: 'نجح التشخيص المحلي. لم يتم الاتصال بأي خدمة خارجية.',
    testFailed: 'فشل التشخيص المحلي. حاول مجددًا.',

    items: 'العناصر المتاحة',
    vault: 'خزنة Bitwarden',
    chooseVault: 'اختر خزنة Bitwarden',
    personal: 'خزنتي (شخصية)',
    folder: 'مجلد مشترك',
    allFolders: 'كل المجلدات المشتركة',
    apply: 'تطبيق المصدر',
    sourceHelp: 'زامن البيانات الوصفية ثم اختر مصدرًا وطبّقه صراحةً. لا تُضمَّن العناصر الشخصية افتراضيًا.',
    sourceWarning: 'تغيير مصدر Bitwarden يمسح كل الأذونات المُعدّة لجميع مشاريع Hermes. هل تريد تطبيقه؟',
    noProjects: 'لا توجد مشاريع Hermes بعد. أضف مشروعًا في Workspace.',

    search: 'البحث في عناصر Bitwarden',
    failed: 'تعذّر تحديث وصول Bitwarden للمشروع. حاول مجددًا.',
    unavailable: 'حدّث الواجهة الخلفية المتصلة لإدارة وصول Bitwarden للمشاريع.',
    sync: 'مزامنة البيانات الوصفية',
    project: 'مشروع Hermes',
    choose: 'اختر مشروعًا',
    stage:
      'تدعم الأذونات التشخيص المحلي والأوامر التي تستخدم أسرارًا والمفعّلة بشكل منفصل. صلاحية تسجيل الدخول في المتصفح مستقلة. لا تُعرض القيم السرية هنا.',
    empty: 'لا توجد عناصر مخزنة مؤقتًا. افتح قفل Bitwarden وزامن البيانات الوصفية للبدء.'
  },
  ru: {
    testAccess: 'Проверить доступ',
    testing: 'Проверка…',
    testHelp: 'Только диагностика: учётные данные не проверяются во внешнем сервисе.',
    testPassed: 'Локальная диагностика пройдена. Внешние сервисы не вызывались.',
    testFailed: 'Локальная диагностика не пройдена. Попробуйте снова.',

    items: 'Доступные элементы',
    vault: 'Хранилище Bitwarden',
    chooseVault: 'Выберите хранилище Bitwarden',
    personal: 'Моё хранилище (личное)',
    folder: 'Общая папка',
    allFolders: 'Все общие папки',
    apply: 'Применить источник',
    sourceHelp:
      'Синхронизируйте метаданные, затем явно выберите и примените источник. Личные элементы по умолчанию исключены.',
    sourceWarning:
      'Смена источника Bitwarden удаляет все подготовленные разрешения для всех проектов Hermes. Применить источник?',
    noProjects: 'Пока нет проектов Hermes. Добавьте проект в Workspace.',

    search: 'Поиск элементов Bitwarden',
    failed: 'Не удалось обновить доступ Bitwarden к проекту. Попробуйте снова.',
    unavailable: 'Обновите подключённый сервер для управления доступом Bitwarden к проектам.',
    sync: 'Синхронизировать метаданные',
    project: 'Проект Hermes',
    choose: 'Выберите проект',
    stage:
      'Разрешения поддерживают локальную диагностику и отдельно включённые команды с секретами. Доступ к входам в браузере независим. Секретные значения здесь не отображаются.',
    empty: 'Нет сохранённых метаданных. Разблокируйте Bitwarden и синхронизируйте метаданные.'
  }
}
