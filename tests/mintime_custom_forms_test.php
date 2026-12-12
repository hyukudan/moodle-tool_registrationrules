<?php
namespace tool_registrationrules;

/**
 * Session-bound timing tokens for native signup and custom enrolment forms.
 *
 * @package tool_registrationrules
 * @copyright 2026 PreparaOposiciones
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers \registrationrule_mintime\rule
 */
final class mintime_custom_forms_test extends \advanced_testcase {
    private function rule(): \registrationrule_mintime\rule {
        $rule = new \registrationrule_mintime\rule();
        $rule->set_id(3);
        $rule->set_type('mintime');
        $rule->set_points(100);
        $rule->set_fallbackpoints(0);
        $rule->set_description('Minimum signup time');
        $rule->set_instance_config((object)['mintime' => 5]);
        return $rule;
    }

    public function test_missing_token_and_expired_session_preserve_fallback(): void {
        global $SESSION;
        $this->resetAfterTest();
        unset($SESSION->registrationrule_mintime_encdata);
        $rule = $this->rule();
        $result = $rule->post_data_check([]);
        $this->assertFalse($result->get_allowed());
        $this->assertSame(0, $result->get_score());
        $token = $rule::create_timestamp();
        unset($SESSION->registrationrule_mintime_encdata);
        $this->assertFalse($rule->post_data_check(['registrationrule_mintime_time' => $token])->get_allowed());
    }

    public function test_elapsed_and_immediate_submissions(): void {
        global $SESSION;
        $this->resetAfterTest();
        $rule = $this->rule();
        $token = \enrol_buynow\checkout\signup_timestamp::create();
        $this->assertSame(24, strlen($token));
        $result = $rule->post_data_check(['registrationrule_mintime_time' => $token]);
        $this->assertFalse($result->get_allowed());
        $this->assertSame(100, $result->get_score());
        $enc = $SESSION->registrationrule_mintime_encdata;
        $elapsed = openssl_encrypt((string)(time()-30), 'AES-256-CBC', $enc['key'], 0, $enc['iv']);
        $this->assertTrue($rule->post_data_check(['registrationrule_mintime_time' => $elapsed])->get_allowed());
        foreach ([null, [], 'bad', str_repeat('x', 24)] as $invalid) {
            $this->assertFalse($rule->post_data_check(['registrationrule_mintime_time' => $invalid])->get_allowed());
        }
    }

    public function test_rendering_another_form_keeps_existing_token_valid(): void {
        global $SESSION;
        $this->resetAfterTest();
        $rule = $this->rule();
        $rule::create_timestamp();
        $enc = $SESSION->registrationrule_mintime_encdata;
        $elapsed = openssl_encrypt((string)(time()-30), 'AES-256-CBC', $enc['key'], 0, $enc['iv']);
        \enrol_buynow\checkout\signup_timestamp::create();
        $this->assertTrue($rule->post_data_check(['registrationrule_mintime_time' => $elapsed])->get_allowed());
    }
}
