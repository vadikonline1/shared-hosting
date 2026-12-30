<?php
// hpanel: copies the contacts and signatures of Roundcube to SnappyMail.
// Run once by setup-webmail.sh, as the webmail's user, on standard input, with
// SNAPPYMAIL set to the new version's directory. Both keep their tables in the
// same database; Roundcube's are only read. Running it again adds nothing twice.

error_reporting(E_ALL & ~E_DEPRECATED);
$_SERVER['HTTP_HOST'] = $_SERVER['SERVER_NAME'] = 'localhost';
$_ENV['SNAPPYMAIL_INCLUDE_AS_API'] = true;
require getenv('SNAPPYMAIL') . '/index.php';

use RainLoop\Providers\AddressBook\Classes\Contact;
use RainLoop\Providers\AddressBook\PdoAddressBook;
use RainLoop\Providers\Storage\Enumerations\StorageType;
use Sabre\VObject\Component\VCard;
use Sabre\VObject\Reader;

$actions = \RainLoop\Api::Actions();
$config = \RainLoop\Api::Config();
$db = new PDO('mysql:' . $config->Get('contacts', 'pdo_dsn'), $config->Get('contacts', 'pdo_user'),
	$config->Get('contacts', 'pdo_password'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$db->exec('SET NAMES utf8mb4');

$rows = static function (string $sql, array $args = []) use ($db): array {
	$q = $db->prepare($sql);
	$q->execute($args);
	return $q->fetchAll();
};

/** A contact's card: Roundcube's own vCard, or one from its columns. */
function card(array $c, array $groups): VCard
{
	$card = null;
	if (trim((string) $c['vcard']) !== '') {
		try {
			$card = Reader::read($c['vcard'], Reader::OPTION_FORGIVING);
		} catch (Throwable) {
		}
	}
	if (!$card instanceof VCard) {
		$card = new VCard(['VERSION' => '4.0']);
		if ($c['firstname'] !== '' || $c['surname'] !== '') {
			$card->add('N', [$c['surname'], $c['firstname'], '', '', '']);
		}
	}
	if (!isset($card->FN) || trim((string) $card->FN) === '') {
		$card->FN = $c['name'] !== '' ? $c['name'] : trim($c['firstname'] . ' ' . $c['surname']);
	}
	if (!isset($card->EMAIL)) {
		foreach (array_filter(array_map('trim', explode(',', $c['email']))) as $email) {
			$card->add('EMAIL', $email);
		}
	}
	if ($groups) {
		$card->CATEGORIES = $groups;
	}
	$card->UID = 'roundcube-' . $c['contact_id'];
	return $card;
}

$contacts = $signatures = $failed = 0;
foreach ($rows('SELECT user_id, username FROM users ORDER BY user_id') as $user) {
	$email = strtolower($user['username']);
	if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
		continue;
	}

	$groups = [];
	foreach ($rows('SELECT m.contact_id, g.name FROM contactgroupmembers m JOIN contactgroups g USING (contactgroup_id)
		WHERE g.user_id = ? AND g.del = 0', [$user['user_id']]) as $g) {
		$groups[$g['contact_id']][] = $g['name'];
	}
	$list = $rows('SELECT * FROM contacts WHERE user_id = ? AND del = 0', [$user['user_id']]);
	if ($list) {
		$book = new PdoAddressBook;
		$book->SetLogger($actions->Logger());
		$book->SetEmail($email);
		foreach ($list as $c) {
			try {
				if ($book->GetContactByID('roundcube-' . $c['contact_id'], true)) {
					continue;
				}
				$contact = new Contact;
				$contact->setVCard(card($c, $groups[$c['contact_id']] ?? []));
				$contact->IdContactStr = 'roundcube-' . $c['contact_id'];
				$book->ContactSave($contact) ? ++$contacts : ++$failed;
			} catch (Throwable $e) {
				++$failed;
				fwrite(STDERR, "contactul {$c['contact_id']}: {$e->getMessage()}\n");
			}
		}
	}

	// Names and signatures; the identity with an empty id is the mailbox's own.
	$storage = $actions->StorageProvider();
	if ($storage->Get($email, StorageType::CONFIG, 'identities')) {
		continue;
	}
	$out = [];
	$main = false;
	foreach ($rows('SELECT * FROM identities WHERE user_id = ? AND del = 0 ORDER BY standard DESC, identity_id', [$user['user_id']]) as $i) {
		$own = !$main && strtolower($i['email']) === $email;
		$main = $main || $own;
		$text = (string) $i['signature'];
		$out[] = [
			'Id' => $own ? '' : 'roundcube-' . $i['identity_id'],
			'Label' => '',
			'Email' => $i['email'],
			'Name' => $i['name'],
			'ReplyTo' => $i['reply-to'],
			'Bcc' => $i['bcc'],
			'Signature' => $text !== '' && $i['html_signature'] ? ':HTML:' . $text : $text,
		];
	}
	if ($out) {
		if (!$main) {
			array_unshift($out, ['Id' => '', 'Email' => $email]);
		}
		if ($storage->Put($email, StorageType::CONFIG, 'identities', json_encode($out, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR))) {
			$signatures += count($out);
		} else {
			++$failed;
		}
	}
}
echo "copiate din Roundcube: $contacts contacte, $signatures identități (nume și semnături)\n";
exit($failed ? 1 : 0);
