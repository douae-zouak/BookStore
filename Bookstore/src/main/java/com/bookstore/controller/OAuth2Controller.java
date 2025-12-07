package com.bookstore.controller;

import javax.servlet.http.HttpSession;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import com.bookstore.domain.ShoppingCart;
import com.bookstore.domain.User;
import com.bookstore.repository.UserRepository;

@Controller
@RequestMapping("/oauth2")
public class OAuth2Controller {

	private static final Logger LOG = LoggerFactory.getLogger(OAuth2Controller.class);

	@Autowired
	private UserRepository userRepository;

	@GetMapping("/success")
	public String oauth2Success(@AuthenticationPrincipal OAuth2User principal, HttpSession session) {
		if (principal != null) {
			String email = principal.getAttribute("email");
			LOG.info("OAuth2 authentication successful for: {}", email);
			
			User user = userRepository.findByEmail(email);

			if (user != null) {
				session.setAttribute("user", user);
				
				// Vérifier que le shopping cart existe, sinon en créer un
				if (user.getShoppingCart() == null) {
					LOG.warn("Shopping cart is null for user: {}. This should not happen.", email);
					ShoppingCart shoppingCart = new ShoppingCart();
					shoppingCart.setUser(user);
					user.setShoppingCart(shoppingCart);
					userRepository.save(user);
				}
				
				LOG.info("User session established for: {}", email);
			} else {
				LOG.error("User not found in database after OAuth2 authentication: {}", email);
			}
		} else {
			LOG.error("OAuth2 principal is null");
		}

		return "redirect:/";
	}
}