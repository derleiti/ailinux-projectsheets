<?php
/**
 * Plugin Name: AILinux ProjectSheets User Proof
 * Description: Issues short-lived signed WordPress-user assertions for
 *              ProjectSheets consent and web login. Any logged-in
 *              AILinux account may onboard; ProjectSheets binds web
 *              session and AI grants to this WP user id and only ever
 *              grants the user's own projects. No password or cookie
 *              leaves WordPress.
 * Version: 1.3.0
 *
 * Install as mu-plugin (mode 644! git-pull lands 640 and WordPress
 * uid 82 cannot read it). Requires in wp-config.php:
 *   define('PROJECTSHEETS_WP_PROOF_SECRET', '<same secret as service env>');
 * The secret must never be committed or shown to agents.
 */
if (!defined('ABSPATH')) { exit; }

add_filter('query_vars', function ($vars) {
    $vars[] = 'projectsheets_consent';
    $vars[] = 'projectsheets_csrf';
    $vars[] = 'projectsheets_login';
    return $vars;
});

add_action('template_redirect', function () {
    // Slice 11: web-UI owner login. Same signed admin proof, own
    // purpose (projectsheets_web_login) bound to a one-time challenge;
    // a consent assertion can never log in and vice versa.
    $login_challenge = get_query_var('projectsheets_login');
    if ($login_challenge) {
        $login_challenge = sanitize_text_field(wp_unslash($login_challenge));
        $login_csrf = sanitize_text_field(wp_unslash(
            get_query_var('projectsheets_csrf')));
        if (!is_user_logged_in()) {
            $back = add_query_arg(
                ['projectsheets_login' => $login_challenge,
                 'projectsheets_csrf' => $login_csrf], home_url('/'));
            wp_safe_redirect(wp_login_url($back));
            exit;
        }
        if (!defined('PROJECTSHEETS_WP_PROOF_SECRET') || !PROJECTSHEETS_WP_PROOF_SECRET) {
            wp_die('ProjectSheets-Proof ist serverseitig nicht konfiguriert.',
                   'ProjectSheets Login', ['response' => 503]);
        }
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            check_admin_referer('projectsheets_login_' . $login_challenge);
            $user = wp_get_current_user();
            $now = time();
            $payload = [
                'iss' => home_url(),
                'site' => home_url(),
                'aud' => 'https://projectsheets.ailinux.me',
                'purpose' => 'projectsheets_web_login',
                'request_id' => $login_challenge,
                'decision' => 'approve',
                'sub' => $user->user_login,
                'sub_id' => (int) $user->ID,
                'is_admin' => current_user_can('manage_options'),
                'roles' => array_values((array) $user->roles),
                'iat' => $now,
                'exp' => $now + 300,
                'nonce' => wp_generate_password(32, false, false),
            ];
            $body = rtrim(strtr(base64_encode(wp_json_encode($payload)), '+/', '-_'), '=');
            $sig = hash_hmac('sha256', $body, PROJECTSHEETS_WP_PROOF_SECRET, true);
            $assertion = $body . '.' . rtrim(strtr(base64_encode($sig), '+/', '-_'), '=');
            header("Content-Security-Policy: default-src 'none'; form-action 'self' https:; frame-ancestors 'none'");
            header('Cross-Origin-Opener-Policy: same-origin-allow-popups');
            header('Referrer-Policy: no-referrer');
            ?>
<!doctype html><meta charset="utf-8"><title>ProjectSheets Login</title>
<p>Anmeldung wird an ProjectSheets übermittelt …</p>
<form id="ps" method="post"
      action="https://projectsheets.ailinux.me/login/callback">
<input type="hidden" name="challenge" value="<?php echo esc_attr($login_challenge); ?>">
<input type="hidden" name="csrf_token" value="<?php echo esc_attr($login_csrf); ?>">
<input type="hidden" name="assertion" value="<?php echo esc_attr($assertion); ?>">
<button type="submit">Weiter</button>
</form>
<script>document.getElementById('ps').submit();</script>
            <?php
            exit;
        }
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'");
        header('Cross-Origin-Opener-Policy: same-origin-allow-popups');
        header('Referrer-Policy: no-referrer');
        ?>
<!doctype html><meta charset="utf-8"><title>ProjectSheets Login</title>
<h1>AILinux ProjectSheets — Login</h1>
<p>Du bist mit deinem AILinux-Konto angemeldet. Bestätige die
Anmeldung an der ProjectSheets-Web-UI. Kein Passwort und kein Cookie
wird an ProjectSheets gesendet, nur eine kurzlebige signierte
Identitäts-Bestätigung für genau diese Anmeldung. Du siehst und
schreibst nur deine eigenen Projekte.</p>
<form method="post">
<?php wp_nonce_field('projectsheets_login_' . $login_challenge); ?>
<button type="submit">Bei ProjectSheets anmelden</button>
</form>
        <?php
        exit;
    }
    $request_id = get_query_var('projectsheets_consent');
    if (!$request_id) { return; }
    $request_id = sanitize_text_field(wp_unslash($request_id));
    $csrf = sanitize_text_field(wp_unslash(get_query_var('projectsheets_csrf')));
    // Slice 8: project selection chosen on the ProjectSheets consent
    // page. It is shown here for the human decision and carried inside
    // the signed assertion; ProjectSheets grants only these projects.
    $raw_projects = $_GET['projectsheets_projects'] ?? ($_POST['projectsheets_projects'] ?? []);
    if (!is_array($raw_projects)) { $raw_projects = [$raw_projects]; }
    $project_ids = [];
    foreach ($raw_projects as $pid) {
        $pid = absint($pid);
        if ($pid > 0) { $project_ids[] = $pid; }
    }
    $project_ids = array_values(array_unique($project_ids));
    $new_project = sanitize_text_field(wp_unslash(
        $_GET['projectsheets_new_project'] ?? ($_POST['projectsheets_new_project'] ?? '')));
    if (strlen($new_project) > 120) { $new_project = substr($new_project, 0, 120); }

    if (!is_user_logged_in()) {
        $back = add_query_arg(
            ['projectsheets_consent' => $request_id,
             'projectsheets_csrf' => $csrf,
             'projectsheets_projects' => $project_ids,
             'projectsheets_new_project' => $new_project], home_url('/'));
        wp_safe_redirect(wp_login_url($back));
        exit;
    }
    if (!defined('PROJECTSHEETS_WP_PROOF_SECRET') || !PROJECTSHEETS_WP_PROOF_SECRET) {
        wp_die('ProjectSheets-Proof ist serverseitig nicht konfiguriert.',
               'ProjectSheets Consent', ['response' => 503]);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        check_admin_referer('projectsheets_consent_' . $request_id);
        $decision = sanitize_text_field(wp_unslash($_POST['decision'] ?? ''));
        if (!in_array($decision, ['approve', 'deny', 'login'], true)) {
            wp_die('Ungültige Entscheidung.', 'ProjectSheets Consent',
                   ['response' => 400]);
        }
        $user = wp_get_current_user();
        $now = time();
        $payload = [
            'iss' => home_url(),
            'site' => home_url(),
            'aud' => 'https://projectsheets.ailinux.me',
            'purpose' => 'projectsheets_consent',
            'request_id' => $request_id,
            'decision' => $decision,
            'sub' => $user->user_login,
            'sub_id' => (int) $user->ID,
            'is_admin' => current_user_can('manage_options'),
            'roles' => array_values((array) $user->roles),
            'iat' => $now,
            'exp' => $now + 300,
            'nonce' => wp_generate_password(32, false, false),
            'project_ids' => $project_ids,
            'new_project_name' => $new_project,
        ];
        $body = rtrim(strtr(base64_encode(wp_json_encode($payload)), '+/', '-_'), '=');
        $sig = hash_hmac('sha256', $body, PROJECTSHEETS_WP_PROOF_SECRET, true);
        $assertion = $body . '.' . rtrim(strtr(base64_encode($sig), '+/', '-_'), '=');
        header("Content-Security-Policy: default-src 'none'; form-action 'self' https:; frame-ancestors 'none'");
        header('Cross-Origin-Opener-Policy: same-origin-allow-popups');
        header('Referrer-Policy: no-referrer');
        ?>
<!doctype html><meta charset="utf-8"><title>ProjectSheets Consent</title>
<p>Entscheidung wird an ProjectSheets übermittelt …</p>
<form id="ps" method="post"
      action="https://projectsheets.ailinux.me/oauth/consent/<?php echo $decision === 'login' ? 'login-callback' : 'decide'; ?>">
<input type="hidden" name="request_id" value="<?php echo esc_attr($request_id); ?>">
<input type="hidden" name="csrf_token" value="<?php echo esc_attr($csrf); ?>">
<input type="hidden" name="assertion" value="<?php echo esc_attr($assertion); ?>">
<input type="hidden" name="approved"
       value="<?php echo $decision === 'approve' ? 'true' : 'false'; ?>">
<button type="submit">Weiter</button>
</form>
<script>document.getElementById('ps').submit();</script>
        <?php
        exit;
    }

    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; frame-ancestors 'none'");
    header('Cross-Origin-Opener-Policy: same-origin-allow-popups');
    header('Referrer-Policy: no-referrer');
    ?>
<!doctype html><meta charset="utf-8"><title>ProjectSheets Consent</title>
<h1>AILinux ProjectSheets — Consent</h1>
<p>Du bist mit deinem AILinux-Konto angemeldet. Eine KI wartet auf
deine Entscheidung zur Verbindungsanfrage
<code><?php echo esc_html($request_id); ?></code>.
Kein Passwort und kein Cookie wird an die KI oder an ProjectSheets
gesendet, nur eine kurzlebige signierte Identitäts-Bestätigung.</p>
<?php if ($project_ids || $new_project) : ?>
<p><strong>Freigabe nur für:</strong>
<?php echo $project_ids ? 'Projekt-ID(s) ' . esc_html(implode(', ', $project_ids)) : ''; ?>
<?php echo $new_project ? ' neues Projekt „' . esc_html($new_project) . '“' : ''; ?>
(Nur deine eigenen Projekte werden freigegeben.)</p>
<form method="post">
<?php wp_nonce_field('projectsheets_consent_' . $request_id); ?>
<?php foreach ($project_ids as $pid) : ?>
<input type="hidden" name="projectsheets_projects[]" value="<?php echo esc_attr($pid); ?>">
<?php endforeach; ?>
<input type="hidden" name="projectsheets_new_project" value="<?php echo esc_attr($new_project); ?>">
<button name="decision" value="approve">Freigeben</button>
<button name="decision" value="deny">Ablehnen</button>
</form>
<?php else : ?>
<p>Weiter zu ProjectSheets: Dort wählst du nach der Anmeldung deine
eigenen Projekte für diese KI aus oder legst ein neues an. Vor der
Anmeldung wurden keine Projekte gezeigt.</p>
<form method="post">
<?php wp_nonce_field('projectsheets_consent_' . $request_id); ?>
<button name="decision" value="login">Anmelden und Projekte wählen</button>
</form>
<?php endif; ?>
    <?php
    exit;
});
